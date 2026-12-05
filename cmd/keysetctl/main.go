// Command keysetctl makes, reads and signs key sets and epoch statements on this Mac. A recovery key is an Ed25519 key whose seed
// lives only in the secret manager.
//
//	keysetctl keygen --public-file <path>
//	keysetctl pub
//	keysetctl show --envelope <file> [--held <file>]
//	keysetctl sign --id <id> --envelope <file> [--expect <file>]
//	keysetctl pop --id <id> --set <file>
//	keysetctl genesis --id <id> --recovery <file> [--pop] [--sign <file> ...]
//	keysetctl assemble --set <file> --sig <id>=<standard base64> ...
//	keysetctl build --class <c> --from <file> (--add <key> | --remove <id> | --replace <id>=<key>)
//	keysetctl build --class <c> --env <env> --genesis --add <key> [--add <key> ...]
//	keysetctl epoch build --env <env> --epoch <n> [--issued-at <RFC 3339>]
//	keysetctl epoch show --envelope <file>
//
// keygen makes a new recovery key. It writes the public key to the public file, one standard base64 line, and refuses a file that
// exists. Then it prints the seed line on standard output: RECOVERY-ED25519-SEED: and the standard base64 of the 32-byte seed. pub
// reads a seed line on standard input and prints the public key, one standard base64 line.
//
// show decodes a key set envelope and prints the class, env, version, each key with the mark added, removed or same against the held
// envelope, and each signature with its role. Without --held, every key counts as added.
//
// sign reads one seed line on standard input and prints {"keyid","sig"}: the standard base64 signature over the exact payload bytes
// that show decodes, for a key set envelope or an epoch statement envelope. It never encodes the payload again. The --id is
// recovery-1 to recovery-5. With --expect, sign refuses unless the payload bytes equal the content of the file (one trailing line break
// aside): the output of build or of epoch build. A script always passes --expect. Without it, sign prints a warning on standard error.
// A separate step merges the signature into the envelope that mgmtd holds.
//
// pop reads one seed line and prints a single-signature envelope of the genesis set in the set file, signed under --id. It refuses a
// seed whose public key is not the key of --id in the set. The set file is the output of build --genesis for the recovery class.
//
// genesis reads one seed line and, for the recovery key --id of the recovery genesis set in --recovery, prints one JSON line:
// pop, the single-signature envelope that proves possession (with --pop), and sigs, the signature of that key over the payload of
// each --sign genesis set of another class. It refuses a seed whose public key is not the key of --id in the recovery set, so the
// seed reaches one process once and signs only sets that the caller built. assemble prints the key set envelope of a set file with
// the given signatures, in the order given.
//
// build prints the next key set as one line of JSON, unsigned, in the form that mgmtd ctl keysets propose reads. With --from, it
// takes the envelope of the held set, gives the next counter of the same epoch and the digest of the held payload, and applies one
// change. A key is the standard base64 of a public key for the recovery and mgmt-keys classes, and the standard base64 of a DER
// certificate for env-roots. The recovery class takes only --replace. The mgmt-keys and env-roots classes take --add and --remove.
// An env-roots set drops each held root that has expired, because the check of the built set refuses an expired root that no held set vouches for, and a held root that a
// cell still needs is never past its end. With --genesis, build prints version 1.1 with the keys in the order given.
//
// epoch build prints the unsigned statement of an epoch as one line of JSON. With --issued-at it uses that time, cut to whole
// seconds, so a caller can rebuild the bytes of a statement that mgmtd proposed and sign it only when they equal that build. epoch show decodes a statement envelope and prints the
// env, the epoch, the time and each signature with its role.
//
// The seed moves only through standard input and standard output, so a caller pipes it from or into the secret manager. A second
// seed line on standard input is an error. On failure the command prints one JSON error line on standard output and exits 1. No
// error line holds a byte of the input.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/cli"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyseed"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// SeedPrefix starts the seed line of a recovery key. The gate token scan and its tests read the same value from internal/keyseed.
const SeedPrefix = keyseed.RecoveryPrefix

const usage = "usage: keysetctl keygen --public-file <path> | pub | show --envelope <file> [--held <file>] | sign --id <id> --envelope <file> [--expect <file>] | " +
	"pop --id <id> --set <file> | genesis --id <id> --recovery <file> [--pop] [--sign <file>...] | assemble --set <file> --sig <id>=<base64>... | " +
	"build --class <c> --from <file> (--add <key> | --remove <id> | --replace <id>=<key>) | " +
	"build --class <c> --env <env> --genesis --add <key>... | epoch build --env <env> --epoch <n> [--issued-at <time>] | epoch show --envelope <file>"

// maxFile is the largest file that a command reads.
const maxFile = 128 << 10

var (
	recoveryIDRE = regexp.MustCompile(`^recovery-[1-5]$`)
	envRE        = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
)

func main() {
	os.Exit(execute(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// execute runs one command. On failure it writes one compact JSON error line to stdout and returns 1.
func execute(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// The output of keygen holds a seed. The buffer has room for it, so it never grows, and it is cleared after the copy.
	var buf bytes.Buffer
	buf.Grow(512)
	defer func() { b := buf.Bytes(); clear(b[:cap(b)]) }()
	if err := dispatch(args, stdin, &buf, stderr); err != nil {
		cli.Fail(stdout, "keysetctl", err)
		return 1
	}
	if _, err := stdout.Write(buf.Bytes()); err != nil {
		return 1
	}
	return 0
}

// list is a flag that repeats.
type list []string

func (l *list) String() string     { return strings.Join(*l, " ") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// command names the flags of a command: string flags, repeated flags and switches.
type command struct{ single, many, bools []string }

var commands = map[string]command{
	"keygen":      {single: []string{"public-file"}},
	"pub":         {},
	"show":        {single: []string{"envelope", "held"}},
	"sign":        {single: []string{"id", "envelope", "expect"}},
	"pop":         {single: []string{"id", "set"}},
	"genesis":     {single: []string{"id", "recovery"}, many: []string{"sign"}, bools: []string{"pop"}},
	"assemble":    {single: []string{"set"}, many: []string{"sig"}},
	"build":       {single: []string{"class", "from", "env"}, many: []string{"add", "remove", "replace"}, bools: []string{"genesis"}},
	"epoch build": {single: []string{"env", "epoch", "issued-at"}},
	"epoch show":  {single: []string{"envelope"}},
}

func dispatch(args []string, stdin io.Reader, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	name := args[0]
	rest := args[1:]
	if name == "epoch" {
		if len(rest) == 0 {
			return errors.New(usage)
		}
		name += " " + rest[0]
		rest = rest[1:]
	}
	c, known := commands[name]
	if !known {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	single := map[string]*string{}
	for _, n := range c.single {
		single[n] = fs.String(n, "", "")
	}
	many := map[string]*list{}
	for _, n := range c.many {
		many[n] = new(list)
		fs.Var(many[n], n, "")
	}
	switches := map[string]*bool{}
	for _, n := range c.bools {
		switches[n] = fs.Bool(n, false, "")
	}
	// The error of the flag package quotes the argument, so the line carries the usage alone.
	if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
		return errors.New(usage)
	}
	one := func(n string) string { return *single[n] }
	switch name {
	case "keygen":
		return keygen(one("public-file"), out)
	case "pub":
		return pub(stdin, out)
	case "show":
		return show(out, one("envelope"), one("held"))
	case "sign":
		return sign(stdin, out, stderr, one("id"), one("envelope"), one("expect"))
	case "pop":
		return pop(stdin, out, one("id"), one("set"))
	case "genesis":
		return genesis(stdin, out, one("id"), one("recovery"), *switches["pop"], *many["sign"])
	case "assemble":
		return assemble(out, one("set"), *many["sig"])
	case "build":
		return build(out, buildArgs{class: one("class"), from: one("from"), env: one("env"), add: *many["add"], remove: *many["remove"],
			replace: *many["replace"], genesis: *switches["genesis"]})
	case "epoch build":
		return epochBuild(out, one("env"), one("epoch"), one("issued-at"))
	default:
		return epochShow(out, one("envelope"))
	}
}

func keygen(publicFile string, out io.Writer) error {
	if publicFile == "" {
		return errors.New("keygen needs --public-file")
	}
	pubKey, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return errors.New("keygen: no random bytes")
	}
	defer clear(key)
	f, err := os.OpenFile(publicFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return errors.New("keygen: the public file cannot be created")
	}
	if _, err := io.WriteString(f, base64.StdEncoding.EncodeToString(pubKey)+"\n"); err != nil {
		f.Close()
		return errors.New("keygen: the public file cannot be written")
	}
	if err := f.Close(); err != nil {
		return errors.New("keygen: the public file cannot be written")
	}
	return writeSeed(out, key)
}

// writeSeed writes the seed line of k and one line break to w, from a buffer that it clears afterwards.
func writeSeed(w io.Writer, k ed25519.PrivateKey) error {
	seed := k.Seed()
	defer clear(seed)
	enc := base64.StdEncoding
	line := make([]byte, 0, len(SeedPrefix)+enc.EncodedLen(len(seed))+1)
	defer func() { clear(line[:cap(line)]) }()
	line = append(line, SeedPrefix...)
	line = enc.AppendEncode(line, seed)
	line = append(line, '\n')
	if _, err := w.Write(line); err != nil {
		return errors.New("recovery seed: write failed")
	}
	return nil
}

func readSeed(stdin io.Reader) (ed25519.PrivateKey, error) {
	k, err := keyseed.Parse(SeedPrefix, stdin)
	if err != nil {
		return nil, fmt.Errorf("recovery %w", err)
	}
	return k, nil
}

func pub(stdin io.Reader, out io.Writer) error {
	key, err := readSeed(stdin)
	if err != nil {
		return err
	}
	defer clear(key)
	_, err = io.WriteString(out, base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))+"\n")
	return err
}

// readFile reads a named file of at most maxFile bytes. Its errors name the flag and never the content.
func readFile(flagName, path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("--%s is needed", flagName)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("--%s: the file cannot be opened", flagName)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(b) > maxFile {
		return nil, fmt.Errorf("--%s: the file cannot be read, or is above %d bytes", flagName, maxFile)
	}
	return b, nil
}

// refused turns an error of the keyset package into text with the detail alone, because the text of the error can quote the input.
func refused(what string, err error) error {
	return fmt.Errorf("%s is refused: %s", what, keyset.Detail(err))
}

// parseSet reads a key set envelope from a file.
func parseSet(flagName, path string) (keyset.Held, []record.Signature, error) {
	data, err := readFile(flagName, path)
	if err != nil {
		return keyset.Held{}, nil, err
	}
	h, sigs, err := keyset.Parse(data)
	if err != nil {
		return keyset.Held{}, nil, refused("the key set", err)
	}
	return h, sigs, nil
}

func role(keyID string) string {
	switch {
	case keyID == "":
		return "none"
	case keyID == approve.KeyIDMgmt:
		return "mgmtd"
	case strings.HasPrefix(keyID, approve.KeyIDRecoveryPrefix):
		return "recovery"
	}
	return "approver"
}

func writeSigs(b *strings.Builder, sigs []record.Signature) {
	b.WriteString("signatures:\n")
	for _, s := range sigs {
		id := s.KeyID
		if id == "" {
			id = "(no keyid)"
		}
		fmt.Fprintf(b, "  %s role=%s\n", id, role(s.KeyID))
	}
}

func versionText(v keyset.Version) string { return fmt.Sprintf("%d.%d", v.Epoch, v.Counter) }

// fingerprint returns the first 16 hex digits of the SHA-256 of the decoded key data.
func fingerprint(data string) string {
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return "unreadable"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:16]
}

func keyLine(k keyset.Key, mark string) string {
	line := fmt.Sprintf("  %s %s sha256:%s %s", k.ID, k.Kind, fingerprint(k.Data), mark)
	if k.Kind == keyset.KindX509 {
		if der, err := base64.StdEncoding.DecodeString(k.Data); err == nil {
			if cert, err := x509.ParseCertificate(der); err == nil {
				line += " notAfter=" + cert.NotAfter.UTC().Format(time.RFC3339)
			}
		}
	}
	return line + "\n"
}

func show(out io.Writer, envelopePath, heldPath string) error {
	h, sigs, err := parseSet("envelope", envelopePath)
	if err != nil {
		return err
	}
	var held *keyset.Held
	if heldPath != "" {
		hh, _, err := parseSet("held", heldPath)
		if err != nil {
			return err
		}
		if hh.Set.Class != h.Set.Class {
			return errors.New("--held: the held set has another class")
		}
		held = &hh
	}
	has := func(set keyset.Set, k keyset.Key) bool {
		return slices.ContainsFunc(set.Keys, func(o keyset.Key) bool { return o.ID == k.ID && o.Data == k.Data })
	}
	var b strings.Builder
	fmt.Fprintf(&b, "kind: key set\nclass: %s\nenv: %s\nversion: %s\n", h.Set.Class, h.Set.Env, versionText(h.Set.Version))
	b.WriteString("keys:\n")
	added, removed := 0, 0
	for _, k := range h.Set.Keys {
		mark := "added"
		if held != nil && has(held.Set, k) {
			mark = "same"
		} else {
			added++
		}
		b.WriteString(keyLine(k, mark))
	}
	if held != nil {
		for _, k := range held.Set.Keys {
			if !has(h.Set, k) {
				removed++
				b.WriteString(keyLine(k, "removed"))
			}
		}
	}
	fmt.Fprintf(&b, "added: %d\nremoved: %d\n", added, removed)
	writeSigs(&b, sigs)
	_, err = io.WriteString(out, b.String())
	return err
}

// signable is a decoded envelope that sign accepts: the payload type, the exact payload bytes and the signatures.
type signable struct {
	payloadType string
	body        []byte
	sigs        []record.Signature
}

// decodeSignable decodes a key set envelope or an epoch statement envelope without any key. It returns the exact payload bytes.
func decodeSignable(data []byte) (signable, error) {
	var probe struct {
		PayloadType string `json:"payloadType"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return signable{}, errors.New("the envelope is not JSON")
	}
	switch probe.PayloadType {
	case keyset.PayloadType:
		h, sigs, err := keyset.Parse(data)
		if err != nil {
			return signable{}, refused("the key set", err)
		}
		body, _, _ := record.Signatures(h.Envelope, keyset.PayloadType)
		return signable{keyset.PayloadType, body, sigs}, nil
	case keyset.EpochPayloadType:
		_, body, sigs, err := decodeStatement(data)
		if err != nil {
			return signable{}, err
		}
		return signable{keyset.EpochPayloadType, body, sigs}, nil
	case approve.DirectoryPayloadType:
		_, sigs, err := approve.ParseDirectory(data)
		if err != nil {
			return signable{}, fmt.Errorf("the directory is refused: %s", approve.RefusalDetail(err))
		}
		body, _, err := record.Signatures(data, approve.DirectoryPayloadType)
		if err != nil {
			return signable{}, errors.New("the directory cannot be decoded")
		}
		return signable{approve.DirectoryPayloadType, body, sigs}, nil
	}
	return signable{}, errors.New("the payload type of the envelope is not a key set, an epoch statement or an approver directory")
}

func decodeStatement(data []byte) (keyset.Statement, []byte, []record.Signature, error) {
	if len(data) > keyset.MaxStatementEnvelopeBytes {
		return keyset.Statement{}, nil, nil, errors.New("the epoch statement envelope is too large")
	}
	body, sigs, err := record.Signatures(data, keyset.EpochPayloadType)
	if err != nil {
		return keyset.Statement{}, nil, nil, errors.New("the epoch statement envelope cannot be decoded")
	}
	var st keyset.Statement
	if err := record.DecodeStrict(body, &st); err != nil || st.Epoch == 0 || st.IssuedAt.IsZero() || !envRE.MatchString(st.Env) {
		return keyset.Statement{}, nil, nil, errors.New("the epoch statement cannot be decoded")
	}
	return st, body, sigs, nil
}

func sign(stdin io.Reader, out, stderr io.Writer, id, envelopePath, expectPath string) error {
	if !recoveryIDRE.MatchString(id) {
		return errors.New("sign needs --id recovery-1 to recovery-5")
	}
	data, err := readFile("envelope", envelopePath)
	if err != nil {
		return err
	}
	it, err := decodeSignable(data)
	if err != nil {
		return err
	}
	if expectPath == "" {
		io.WriteString(stderr, "warning: sign without --expect signs any payload. A script passes the file that build made\n")
	} else {
		want, err := readFile("expect", expectPath)
		if err != nil {
			return err
		}
		if !bytes.Equal(bytes.TrimSuffix(want, []byte("\n")), it.body) {
			return errors.New("the payload of the envelope is not the payload in --expect, so nothing is signed")
		}
	}
	key, err := readSeed(stdin)
	if err != nil {
		return err
	}
	defer clear(key)
	env, err := record.SignEnvelopeAs(it.payloadType, id, it.body, key)
	if err != nil {
		return errors.New("the payload cannot be signed")
	}
	_, sigs, err := record.Signatures(env, it.payloadType)
	if err != nil || len(sigs) != 1 {
		return errors.New("the payload cannot be signed")
	}
	b, err := json.Marshal(struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}{id, base64.StdEncoding.EncodeToString(sigs[0].Sig)})
	if err != nil {
		return errors.New("the signature cannot be encoded")
	}
	_, err = out.Write(append(b, '\n'))
	return err
}

// canonical validates a set the way a signer does and returns its payload bytes. A throwaway key signs, and nothing keeps it.
func canonical(s keyset.Set) ([]byte, error) {
	_, throwaway, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("no random bytes")
	}
	defer clear(throwaway)
	env, err := keyset.Sign(s, "recovery-1", throwaway)
	if err != nil {
		return nil, refused("the set", err)
	}
	body, _, err := record.Signatures(env, keyset.PayloadType)
	if err != nil {
		return nil, errors.New("the set cannot be encoded")
	}
	return body, nil
}

func pop(stdin io.Reader, out io.Writer, id, setPath string) error {
	if !recoveryIDRE.MatchString(id) {
		return errors.New("pop needs --id recovery-1 to recovery-5")
	}
	data, err := readFile("set", setPath)
	if err != nil {
		return err
	}
	var s keyset.Set
	if err := record.DecodeStrict(data, &s); err != nil {
		return errors.New("--set: the file is not a key set")
	}
	if s.Class != keyset.ClassRecovery || s.Version != (keyset.Version{Epoch: 1, Counter: 1}) || s.PreviousSHA256 != "" {
		return errors.New("--set: a proof of possession covers a genesis of the recovery class")
	}
	body, err := canonical(s)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(s.Keys, func(k keyset.Key) bool { return k.ID == id })
	if i < 0 {
		return errors.New("--set: the set holds no key with that ID")
	}
	key, err := readSeed(stdin)
	if err != nil {
		return err
	}
	defer clear(key)
	if base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != s.Keys[i].Data {
		return errors.New("the seed does not belong to that key of the set")
	}
	env, err := record.SignEnvelopeAs(keyset.PayloadType, id, body, key)
	if err != nil {
		return errors.New("the payload cannot be signed")
	}
	_, err = out.Write(append(env, '\n'))
	return err
}

type buildArgs struct {
	class, from, env     string
	add, remove, replace list
	genesis              bool
}

// keyOf makes the entry of a key set for the value of a flag. recoveryID is the ID that a recovery key takes, and the other classes
// ignore it.
func keyOf(class, recoveryID, value string) (keyset.Key, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return keyset.Key{}, errors.New("a key is not standard base64")
	}
	switch class {
	case keyset.ClassEnvRoots:
		if _, err := x509.ParseCertificate(raw); err != nil {
			return keyset.Key{}, errors.New("a root is not a DER certificate")
		}
		sum := sha256.Sum256(raw)
		return keyset.Key{ID: hex.EncodeToString(sum[:])[:16], Kind: keyset.KindX509, Data: value}, nil
	case keyset.ClassMgmtKeys, keyset.ClassRecovery:
		if len(raw) != ed25519.PublicKeySize {
			return keyset.Key{}, errors.New("a key is not an Ed25519 public key")
		}
		id := keyset.MgmtKeyID(raw)
		if class == keyset.ClassRecovery {
			id = recoveryID
		}
		return keyset.Key{ID: id, Kind: keyset.KindEd25519, Data: value}, nil
	}
	return keyset.Key{}, errors.New("--class is recovery, mgmt-keys or env-roots")
}

func build(out io.Writer, a buildArgs) error {
	var next keyset.Set
	var err error
	if a.genesis {
		next, err = buildGenesis(a)
	} else {
		next, err = buildNext(a)
	}
	if err != nil {
		return err
	}
	slices.SortFunc(next.Keys, func(x, y keyset.Key) int { return strings.Compare(x.ID, y.ID) })
	if _, err := canonical(next); err != nil {
		return err
	}
	b, err := json.Marshal(next)
	if err != nil {
		return errors.New("the set cannot be encoded")
	}
	_, err = out.Write(append(b, '\n'))
	return err
}

func buildGenesis(a buildArgs) (keyset.Set, error) {
	if a.from != "" || len(a.remove) > 0 || len(a.replace) > 0 || len(a.add) == 0 {
		return keyset.Set{}, errors.New("build --genesis takes --class, --env and one or more --add, and no --from, --remove or --replace")
	}
	if !envRE.MatchString(a.env) {
		return keyset.Set{}, errors.New("--env is a DNS label")
	}
	s := keyset.Set{Class: a.class, Env: a.env, Version: keyset.Version{Epoch: 1, Counter: 1}}
	for i, v := range a.add {
		k, err := keyOf(a.class, approve.KeyIDRecoveryPrefix+strconv.Itoa(i+1), v)
		if err != nil {
			return keyset.Set{}, err
		}
		s.Keys = append(s.Keys, k)
	}
	return s, nil
}

func buildNext(a buildArgs) (keyset.Set, error) {
	if a.env != "" || len(a.add)+len(a.remove)+len(a.replace) != 1 {
		return keyset.Set{}, errors.New("build takes --class, --from and exactly one of --add, --remove and --replace")
	}
	held, _, err := parseSet("from", a.from)
	if err != nil {
		return keyset.Set{}, err
	}
	cur := held.Set
	if a.class != cur.Class {
		return keyset.Set{}, errors.New("--class is not the class of the --from set")
	}
	next := keyset.Set{Class: cur.Class, Env: cur.Env, Version: keyset.Version{Epoch: cur.Version.Epoch, Counter: cur.Version.Counter + 1},
		PreviousSHA256: held.PayloadSHA256, Keys: slices.Clone(cur.Keys)}
	switch cur.Class {
	case keyset.ClassRecovery:
		if len(a.replace) != 1 {
			return keyset.Set{}, errors.New("a recovery change takes one --replace <id>=<key>")
		}
		id, value, ok := strings.Cut(a.replace[0], "=")
		i := slices.IndexFunc(next.Keys, func(k keyset.Key) bool { return k.ID == id })
		if !ok || i < 0 {
			return keyset.Set{}, errors.New("--replace names a key of the set as <id>=<key>")
		}
		k, err := keyOf(cur.Class, id, value)
		if err != nil {
			return keyset.Set{}, err
		}
		next.Keys[i] = k
	default:
		if len(a.replace) > 0 {
			return keyset.Set{}, errors.New("only a recovery change takes --replace")
		}
		if len(a.remove) == 1 {
			i := slices.IndexFunc(next.Keys, func(k keyset.Key) bool { return k.ID == a.remove[0] })
			if i < 0 {
				return keyset.Set{}, errors.New("--remove names no key of the set")
			}
			next.Keys = slices.Delete(next.Keys, i, i+1)
		}
		if cur.Class == keyset.ClassEnvRoots {
			next.Keys = slices.DeleteFunc(next.Keys, expired)
		}
		if len(a.add) == 1 {
			k, err := keyOf(cur.Class, "", a.add[0])
			if err != nil {
				return keyset.Set{}, err
			}
			if slices.ContainsFunc(next.Keys, func(o keyset.Key) bool { return o.ID == k.ID }) {
				return keyset.Set{}, errors.New("--add names a key that the set holds")
			}
			next.Keys = append(next.Keys, k)
		}
	}
	return next, nil
}

// expired reports whether a root of a held set has passed its end.
func expired(k keyset.Key) bool {
	der, err := base64.StdEncoding.DecodeString(k.Data)
	if err != nil {
		return false
	}
	cert, err := x509.ParseCertificate(der)
	return err == nil && !time.Now().Before(cert.NotAfter)
}

func epochBuild(out io.Writer, env, epoch, issuedAt string) error {
	if !envRE.MatchString(env) {
		return errors.New("epoch build needs --env, a DNS label")
	}
	n, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil || n == 0 {
		return errors.New("epoch build needs --epoch, a whole number above 0")
	}
	at := time.Now()
	if issuedAt != "" {
		if at, err = time.Parse(time.RFC3339, issuedAt); err != nil {
			return errors.New("--issued-at is an RFC 3339 time")
		}
	}
	b, err := json.Marshal(keyset.Statement{Env: env, Epoch: n, IssuedAt: at.UTC().Truncate(time.Second)})
	if err != nil {
		return errors.New("the statement cannot be encoded")
	}
	_, err = out.Write(append(b, '\n'))
	return err
}

func epochShow(out io.Writer, envelopePath string) error {
	data, err := readFile("envelope", envelopePath)
	if err != nil {
		return err
	}
	st, _, sigs, err := decodeStatement(data)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "kind: epoch statement\nenv: %s\nepoch: %d\nissuedAt: %s\n", st.Env, st.Epoch, st.IssuedAt.UTC().Format(time.RFC3339))
	writeSigs(&b, sigs)
	_, err = io.WriteString(out, b.String())
	return err
}

// readSet reads a key set file as build prints it and returns the set with the payload bytes that a signer signs.
func readSet(flagName, path string) (keyset.Set, []byte, error) {
	data, err := readFile(flagName, path)
	if err != nil {
		return keyset.Set{}, nil, err
	}
	var s keyset.Set
	if err := record.DecodeStrict(bytes.TrimSuffix(data, []byte("\n")), &s); err != nil {
		return keyset.Set{}, nil, fmt.Errorf("--%s: the file is not a key set", flagName)
	}
	body, err := canonical(s)
	if err != nil {
		return keyset.Set{}, nil, err
	}
	return s, body, nil
}

// genesis proves the possession of the recovery key id, and signs each genesis set of another class, with one seed.
func genesis(stdin io.Reader, out io.Writer, id, recoveryPath string, proof bool, signPaths list) error {
	if !recoveryIDRE.MatchString(id) {
		return errors.New("genesis needs --id recovery-1 to recovery-5")
	}
	rs, rbody, err := readSet("recovery", recoveryPath)
	if err != nil {
		return err
	}
	if rs.Class != keyset.ClassRecovery || rs.Version != (keyset.Version{Epoch: 1, Counter: 1}) || rs.PreviousSHA256 != "" {
		return errors.New("--recovery: a genesis of the recovery class is needed")
	}
	i := slices.IndexFunc(rs.Keys, func(k keyset.Key) bool { return k.ID == id })
	if i < 0 {
		return errors.New("--recovery: the set holds no key with that ID")
	}
	type target struct {
		class string
		body  []byte
	}
	var targets []target
	for _, p := range signPaths {
		s, body, err := readSet("sign", p)
		if err != nil {
			return err
		}
		if s.Class == keyset.ClassRecovery || s.Env != rs.Env || s.Version != (keyset.Version{Epoch: 1, Counter: 1}) || s.PreviousSHA256 != "" ||
			slices.ContainsFunc(targets, func(t target) bool { return t.class == s.Class }) {
			return errors.New("--sign: a genesis set of the mgmt-keys or env-roots class of the same env is needed, once for each class")
		}
		targets = append(targets, target{s.Class, body})
	}
	if !proof && len(targets) == 0 {
		return errors.New("genesis needs --pop or --sign")
	}
	key, err := readSeed(stdin)
	if err != nil {
		return err
	}
	defer clear(key)
	if base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != rs.Keys[i].Data {
		return errors.New("the seed does not belong to that key of the set")
	}
	type sigLine struct {
		Class string `json:"class"`
		Sig   string `json:"sig"`
	}
	res := struct {
		Pop  json.RawMessage `json:"pop,omitempty"`
		Sigs []sigLine       `json:"sigs"`
	}{Sigs: []sigLine{}}
	if proof {
		if res.Pop, err = record.SignEnvelopeAs(keyset.PayloadType, id, rbody, key); err != nil {
			return errors.New("the payload cannot be signed")
		}
	}
	for _, t := range targets {
		env, err := record.SignEnvelopeAs(keyset.PayloadType, id, t.body, key)
		if err != nil {
			return errors.New("the payload cannot be signed")
		}
		_, sigs, err := record.Signatures(env, keyset.PayloadType)
		if err != nil || len(sigs) != 1 {
			return errors.New("the payload cannot be signed")
		}
		res.Sigs = append(res.Sigs, sigLine{t.class, base64.StdEncoding.EncodeToString(sigs[0].Sig)})
	}
	b, err := json.Marshal(res)
	if err != nil {
		return errors.New("the result cannot be encoded")
	}
	_, err = out.Write(append(b, '\n'))
	return err
}

// assemble prints the key set envelope of a set file with the given signatures. It verifies nothing: mgmtd checks the signers.
func assemble(out io.Writer, setPath string, sigs list) error {
	_, body, err := readSet("set", setPath)
	if err != nil {
		return err
	}
	if len(sigs) == 0 || len(sigs) > record.MaxSignatures {
		return fmt.Errorf("assemble needs one to %d --sig", record.MaxSignatures)
	}
	var all []record.Signature
	for _, v := range sigs {
		id, b64, ok := strings.Cut(v, "=")
		raw, err := base64.StdEncoding.Strict().DecodeString(b64)
		if !ok || id == "" || err != nil || len(raw) != ed25519.SignatureSize {
			return errors.New("--sig is <id>=<standard base64 of a 64-byte signature>")
		}
		all = append(all, record.Signature{KeyID: id, Sig: raw})
	}
	env, err := record.Assemble(keyset.PayloadType, body, all)
	if err != nil {
		return errors.New("the envelope cannot be assembled")
	}
	_, err = out.Write(append(env, '\n'))
	return err
}
