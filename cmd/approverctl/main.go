// Command approverctl makes, reads and uses approver keys on this Mac. An approver key is an Ed25519 key that signs a pending bundle
// set or a pending approver directory.
//
//	approverctl keygen --public-file <path>
//	approverctl pub
//	approverctl show --envelope <file> [--base <file>]
//	approverctl sign --id <id> --envelope <file>
//	approverctl directory init --env <env> --approver <id>:<role>[,<role>]:<pubfile> ...
//	approverctl directory change --from <file> [--add <id>:<role>[,<role>]:<pubfile>] [--remove <id>] [--set-key <id>:<pubfile>] ...
//	approverctl directory sign --id <id> --envelope <file>
//	approverctl directory assemble --envelope <file> --sig <id>=<standard base64> ...
//
// keygen makes a new key. It writes the public key to the public file, one standard base64 line, and refuses a file that exists.
// Then it prints the seed line on standard output: APPROVER-ED25519-SEED: and the standard base64 of the 32-byte seed. pub reads a
// seed line on standard input and prints the public key, one standard base64 line.
//
// show decodes the payload of an attestation envelope of a bundle set, or of a directory envelope, and prints what a person
// approves: the kind, env, target, version, author, floor, each component with its class and a changed mark, the role that the
// changes need, and each signature by its keyid. The base file holds the class base as one JSON object of component names and
// digests. Without it, every component counts as changed. For a directory, the base file is the envelope of the held directory.
// sign reads a seed line on standard input and prints {"keyid","sig"}: the standard base64 signature over the exact payload bytes
// of the envelope. It signs only a payload that show decodes. It never encodes the payload again.
//
// directory init and change print an unsigned directory as one line of JSON, in the form that mgmtd ctl approvers propose reads.
// directory sign reads that line, or a directory envelope, and signs the payload bytes as sign does. A line that is not in the
// canonical form of its directory is refused, because mgmtd encodes the directory again before it signs. directory assemble
// prints a directory envelope with the payload of the file and the given signatures.
//
// The seed moves only through standard input and standard output, so a caller pipes it from or into the secret manager. On failure
// the command prints one JSON error line on standard output and exits 1. No error line holds a byte of standard input.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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
	"strings"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/cli"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyseed"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const usage = "usage: approverctl keygen --public-file <path> | pub | show --envelope <file> [--base <file>] | sign --id <id> --envelope <file> | " +
	"directory init --env <env> --approver <id>:<role>:<pubfile>... | directory change --from <file> [--add <id>:<role>:<pubfile>] [--remove <id>] [--set-key <id>:<pubfile>] | " +
	"directory sign --id <id> --envelope <file> | directory assemble --envelope <file> --sig <id>=<base64>..."

// maxFile is the largest file that a command reads. An envelope holds at most a statement of 16 KiB or a directory of 8 KiB.
const maxFile = 128 << 10

var idRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

func main() {
	os.Exit(execute(os.Args[1:], os.Stdin, os.Stdout))
}

// execute runs one command. On failure it writes one compact JSON error line to stdout and returns 1.
func execute(args []string, stdin io.Reader, stdout io.Writer) int {
	return cli.Run(stdout, "approverctl", func(out io.Writer) error { return dispatch(args, stdin, out) })
}

// list is a flag that repeats.
type list []string

func (l *list) String() string     { return strings.Join(*l, " ") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// command names the flags of a command: string flags, and repeated flags.
type command struct{ single, many []string }

var commands = map[string]command{
	"keygen":             {single: []string{"public-file"}},
	"pub":                {},
	"show":               {single: []string{"envelope", "base"}},
	"sign":               {single: []string{"id", "envelope"}},
	"directory init":     {single: []string{"env"}, many: []string{"approver"}},
	"directory change":   {single: []string{"from"}, many: []string{"add", "remove", "set-key"}},
	"directory sign":     {single: []string{"id", "envelope"}},
	"directory assemble": {single: []string{"envelope"}, many: []string{"sig"}},
}

func dispatch(args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	name := args[0]
	rest := args[1:]
	if name == "directory" {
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
		return show(out, one("envelope"), one("base"))
	case "sign":
		return sign(stdin, out, one("id"), one("envelope"), false)
	case "directory init":
		return directoryInit(out, one("env"), *many["approver"])
	case "directory change":
		return directoryChange(out, one("from"), *many["add"], *many["remove"], *many["set-key"])
	case "directory sign":
		return sign(stdin, out, one("id"), one("envelope"), true)
	default:
		return directoryAssemble(out, one("envelope"), *many["sig"])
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
		return fmt.Errorf("keygen: create the public file: %w", err)
	}
	if _, err := io.WriteString(f, base64.StdEncoding.EncodeToString(pubKey)+"\n"); err != nil {
		f.Close()
		return fmt.Errorf("keygen: write the public file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("keygen: write the public file: %w", err)
	}
	return writeSeed(out, key)
}

// writeSeed writes the seed line of k and one line break to w, from a buffer that it clears afterwards.
func writeSeed(w io.Writer, k ed25519.PrivateKey) error {
	seed := k.Seed()
	defer clear(seed)
	enc := base64.StdEncoding
	line := make([]byte, 0, len(approve.SeedPrefix)+enc.EncodedLen(len(seed))+1)
	defer func() { clear(line[:cap(line)]) }()
	line = append(line, approve.SeedPrefix...)
	line = enc.AppendEncode(line, seed)
	line = append(line, '\n')
	if _, err := w.Write(line); err != nil {
		return errors.New("approver seed: write failed")
	}
	return nil
}

func readSeed(stdin io.Reader) (ed25519.PrivateKey, error) {
	k, err := keyseed.Parse(approve.SeedPrefix, stdin)
	if err != nil {
		return nil, fmt.Errorf("approver %w", err)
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

// item is a decoded envelope: what show prints and what sign signs.
type item struct {
	payloadType string
	body        []byte
	sigs        []record.Signature
	statement   *bundle.Statement
	held        *approve.Held
}

// decodeEnvelope decodes an envelope of a bundle set or of a directory without any key. It returns the exact payload bytes.
func decodeEnvelope(data []byte) (item, error) {
	var probe struct {
		PayloadType string `json:"payloadType"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return item{}, errors.New("the envelope is not JSON")
	}
	switch probe.PayloadType {
	case bundle.PayloadType:
		body, sigs, err := record.Signatures(data, bundle.PayloadType)
		if err != nil {
			return item{}, errors.New("the envelope cannot be decoded")
		}
		st, err := decodeStatement(body)
		if err != nil {
			return item{}, err
		}
		return item{payloadType: bundle.PayloadType, body: body, sigs: sigs, statement: &st}, nil
	case approve.DirectoryPayloadType:
		_, sigs, err := record.Signatures(data, approve.DirectoryPayloadType)
		if err != nil {
			return item{}, errors.New("the envelope cannot be decoded")
		}
		h, _, err := approve.ParseDirectory(data)
		if err != nil {
			return item{}, fmt.Errorf("the directory is refused: %s", approve.RefusalDetail(err))
		}
		body, _, _ := record.Signatures(data, approve.DirectoryPayloadType)
		return item{payloadType: approve.DirectoryPayloadType, body: body, sigs: sigs, held: &h}, nil
	}
	return item{}, errors.New("the payload type of the envelope is not a bundle set or a directory")
}

// decodeStatement decodes the payload of a bundle attestation strictly and checks that the subjects match the components.
func decodeStatement(body []byte) (bundle.Statement, error) {
	var st bundle.Statement
	if len(body) > bundle.MaxStatementBytes || record.DecodeStrict(body, &st) != nil {
		return st, errors.New("the statement cannot be decoded")
	}
	p := st.Predicate
	if st.Type != bundle.StatementType || st.PredicateType != bundle.PredicateType || !idRE.MatchString(p.Env) || !idRE.MatchString(p.Target) ||
		p.Version.Epoch == 0 || len(st.Subject) != len(p.Components)+1 {
		return st, errors.New("the statement is no bundle set")
	}
	return st, nil
}

// digests maps each component name of the statement to its digest, from the subjects.
func digests(st bundle.Statement) (map[string]string, error) {
	prefix := "bundles/" + st.Predicate.Target + "/"
	out := map[string]string{}
	for _, s := range st.Subject {
		if name, ok := strings.CutPrefix(s.Name, prefix); ok && name != "root" {
			out[name] = "sha256:" + s.Digest.SHA256
		}
	}
	for _, c := range st.Predicate.Components {
		if _, ok := out[c.Name]; !ok {
			return nil, errors.New("the statement has no subject for a component")
		}
	}
	return out, nil
}

func versionText(v bundle.Version) string { return fmt.Sprintf("%d.%d", v.Epoch, v.Counter) }

func show(out io.Writer, envelopePath, basePath string) error {
	data, err := readFile("envelope", envelopePath)
	if err != nil {
		return err
	}
	it, err := decodeEnvelope(data)
	if err != nil {
		return err
	}
	var base []byte
	if basePath != "" {
		if base, err = readFile("base", basePath); err != nil {
			return err
		}
	}
	var b strings.Builder
	if it.statement != nil {
		err = showSet(&b, *it.statement, base)
	} else {
		err = showDirectory(&b, *it.held, base)
	}
	if err != nil {
		return err
	}
	b.WriteString("approvals:")
	if len(it.sigs) == 0 {
		b.WriteString(" none")
	}
	b.WriteString("\n")
	for _, s := range it.sigs {
		id := s.KeyID
		if id == "" {
			id = "(no keyid)"
		}
		fmt.Fprintf(&b, "  signature %s\n", id)
	}
	_, err = io.WriteString(out, b.String())
	return err
}

func showSet(b *strings.Builder, st bundle.Statement, baseJSON []byte) error {
	p := st.Predicate
	subj, err := digests(st)
	if err != nil {
		return err
	}
	var base map[string]string
	if baseJSON != nil {
		if err := record.DecodeStrict(baseJSON, &base); err != nil {
			return errors.New("--base: the file is not one JSON object of component names and digests")
		}
	}
	policy := bundle.DefaultPolicy()
	classOf := func(name string) string { return policy.Roles["cell"].Components[name] }
	set := bundle.Set{Version: p.Version}
	for _, c := range p.Components {
		set.Components = append(set.Components, bundle.Component{Name: c.Name, Digest: subj[c.Name]})
	}
	fmt.Fprintf(b, "kind: bundle set\nenv: %s\ntarget: %s\nversion: %s\n", p.Env, p.Target, versionText(p.Version))
	if p.Author != "" {
		fmt.Fprintf(b, "author: %s\n", p.Author)
	} else {
		b.WriteString("author: (none)\n")
	}
	if p.Floor != (bundle.Version{}) {
		fmt.Fprintf(b, "floor: %s\n", versionText(p.Floor))
	} else {
		b.WriteString("floor: (none)\n")
	}
	b.WriteString("components:\n")
	changed := 0
	for _, c := range set.Components {
		class := classOf(c.Name)
		if class == "" {
			class = "unknown"
		}
		mark := "changed"
		if d, ok := base[c.Name]; ok && base != nil && d == c.Digest {
			mark = "same"
		} else {
			changed++
		}
		fmt.Fprintf(b, "  %s class=%s %s digest=%s\n", c.Name, class, mark, c.Digest)
	}
	var gone []string
	for name := range base {
		if _, ok := subj[name]; !ok {
			gone = append(gone, name)
		}
	}
	slices.Sort(gone)
	for _, name := range gone {
		class := classOf(name)
		if class == "" {
			class = "unknown"
		}
		fmt.Fprintf(b, "  %s class=%s removed\n", name, class)
	}
	need := approve.ClassNeed(set, base, classOf)
	if need == "" {
		need = "any role"
	}
	fmt.Fprintf(b, "changed: %d\nrole needed: %s\n", changed+len(gone), need)
	return nil
}

func showDirectory(b *strings.Builder, h approve.Held, baseEnvelope []byte) error {
	d := h.Directory
	prev := map[string]approve.Approver{}
	if baseEnvelope != nil {
		bh, _, err := approve.ParseDirectory(baseEnvelope)
		if err != nil {
			return errors.New("--base: the file is no directory envelope")
		}
		for _, a := range bh.Directory.Approvers {
			prev[a.ID] = a
		}
	}
	fmt.Fprintf(b, "kind: directory\nenv: %s\nversion: %s\nprevious: %s\napprovers:\n", d.Env, versionText(d.Version), d.PreviousSHA256)
	seen := map[string]bool{}
	for _, a := range d.Approvers {
		seen[a.ID] = true
		mark := "changed"
		switch o, ok := prev[a.ID]; {
		case baseEnvelope == nil:
			mark = "changed"
		case !ok:
			mark = "added"
		case o.PublicKey.Equal(a.PublicKey) && slices.Equal(o.Roles, a.Roles):
			mark = "same"
		}
		fmt.Fprintf(b, "  %s roles=%s %s key=%s\n", a.ID, strings.Join(a.Roles, ","), mark, keySHA(a.PublicKey))
	}
	for id := range prev {
		if !seen[id] {
			fmt.Fprintf(b, "  %s removed\n", id)
		}
	}
	return nil
}

func keySHA(k ed25519.PublicKey) string {
	sum := sha256.Sum256(k)
	return hex.EncodeToString(sum[:])
}

// sign prints the signature of the approver over the payload bytes of the envelope. With directory set it also accepts an unsigned
// directory in canonical form. It signs only what decodes.
func sign(stdin io.Reader, out io.Writer, id, path string, directory bool) error {
	if !idRE.MatchString(id) || len(id) > 32 || id == approve.KeyIDMgmt {
		return errors.New("sign needs --id, a DNS label of at most 32 characters")
	}
	data, err := readFile("envelope", path)
	if err != nil {
		return err
	}
	var payloadType string
	var body []byte
	if directory {
		if payloadType, body, err = directoryPayload(data); err != nil {
			return err
		}
	} else {
		it, err := decodeEnvelope(data)
		if err != nil {
			return err
		}
		if it.statement == nil {
			return errors.New("sign takes an envelope of a bundle set. A directory goes to directory sign")
		}
		payloadType, body = it.payloadType, it.body
	}
	key, err := readSeed(stdin)
	if err != nil {
		return err
	}
	defer clear(key)
	signed, err := record.SignEnvelopeAs(payloadType, id, body, key)
	if err != nil {
		return errors.New("sign: the signature failed")
	}
	_, sigs, err := record.Signatures(signed, payloadType)
	if err != nil || len(sigs) != 1 {
		return errors.New("sign: the signature failed")
	}
	return json.NewEncoder(out).Encode(struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}{id, base64.StdEncoding.EncodeToString(sigs[0].Sig)})
}

// directoryPayload returns the payload type and the exact payload bytes of a directory file: an envelope, or an unsigned directory
// in the canonical form that directory init and change print.
func directoryPayload(data []byte) (string, []byte, error) {
	if bytes.Contains(data, []byte(`"payloadType"`)) {
		it, err := decodeEnvelope(data)
		if err != nil {
			return "", nil, err
		}
		if it.held == nil {
			return "", nil, errors.New("directory sign takes an envelope of a directory")
		}
		return it.payloadType, it.body, nil
	}
	line := bytes.TrimSuffix(data, []byte("\n"))
	var d approve.Directory
	if err := record.DecodeStrict(line, &d); err != nil {
		return "", nil, errors.New("the file is no directory")
	}
	canon, err := canonical(d)
	if err != nil {
		return "", nil, err
	}
	if !bytes.Equal(canon, line) {
		return "", nil, errors.New("the directory is not in canonical form. Make it again with directory init or change")
	}
	return approve.DirectoryPayloadType, canon, nil
}

// canonical returns the payload bytes that mgmtd signs for d, or the refusal of the shape rules.
func canonical(d approve.Directory) ([]byte, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("no random bytes")
	}
	defer clear(key)
	env, err := approve.SignDirectory(d, approve.KeyIDMgmt, key)
	if err != nil {
		return nil, fmt.Errorf("the directory is refused: %s", approve.RefusalDetail(err))
	}
	body, _, err := record.Signatures(env, approve.DirectoryPayloadType)
	if err != nil {
		return nil, errors.New("the directory cannot be encoded")
	}
	return body, nil
}

func printDirectory(out io.Writer, d approve.Directory) error {
	body, err := canonical(d)
	if err != nil {
		return err
	}
	_, err = out.Write(append(body, '\n'))
	return err
}

func readPubFile(path string) (ed25519.PublicKey, error) {
	b, err := readFile("pubfile", path)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(string(b), "\n"))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("a public file does not hold one standard base64 line of a 32-byte key")
	}
	return ed25519.PublicKey(raw), nil
}

// parseApprover parses <id>:<role>[,<role>]:<pubfile>.
func parseApprover(spec string) (approve.Approver, error) {
	parts := strings.SplitN(spec, ":", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return approve.Approver{}, errors.New("an approver is <id>:<role>[,<role>]:<pubfile>")
	}
	key, err := readPubFile(parts[2])
	if err != nil {
		return approve.Approver{}, err
	}
	return approve.Approver{ID: parts[0], Roles: strings.Split(parts[1], ","), PublicKey: key}, nil
}

func sortApprovers(as []approve.Approver) {
	slices.SortFunc(as, func(a, b approve.Approver) int { return strings.Compare(a.ID, b.ID) })
}

func directoryInit(out io.Writer, env string, specs []string) error {
	if env == "" || len(specs) == 0 {
		return errors.New("directory init needs --env and at least one --approver")
	}
	d := approve.Directory{Env: env, Version: approve.Version{Epoch: 1, Counter: 1}}
	for _, s := range specs {
		a, err := parseApprover(s)
		if err != nil {
			return err
		}
		d.Approvers = append(d.Approvers, a)
	}
	sortApprovers(d.Approvers)
	return printDirectory(out, d)
}

func directoryChange(out io.Writer, from string, add, remove, setKey []string) error {
	data, err := readFile("from", from)
	if err != nil {
		return err
	}
	var base approve.Held
	if bytes.Contains(data, []byte(`"payloadType"`)) {
		h, _, err := approve.ParseDirectory(data)
		if err != nil {
			return fmt.Errorf("--from: the directory is refused: %s", approve.RefusalDetail(err))
		}
		base = h
	} else {
		_, body, err := directoryPayload(data)
		if err != nil {
			return err
		}
		var d approve.Directory
		if err := record.DecodeStrict(body, &d); err != nil {
			return errors.New("--from: the file is no directory")
		}
		sum := sha256.Sum256(body)
		base = approve.Held{Directory: d, PayloadSHA256: hex.EncodeToString(sum[:])}
	}
	if len(add)+len(remove)+len(setKey) == 0 {
		return errors.New("directory change needs --add, --remove or --set-key")
	}
	if base.PayloadSHA256 == "" {
		body, _, _ := record.Signatures(base.Envelope, approve.DirectoryPayloadType)
		sum := sha256.Sum256(body)
		base.PayloadSHA256 = hex.EncodeToString(sum[:])
	}
	d := base.Directory
	d.Approvers = slices.Clone(d.Approvers)
	d.PreviousSHA256 = base.PayloadSHA256
	d.Version.Counter++
	find := func(id string) int { return slices.IndexFunc(d.Approvers, func(a approve.Approver) bool { return a.ID == id }) }
	for _, s := range add {
		a, err := parseApprover(s)
		if err != nil {
			return err
		}
		if find(a.ID) >= 0 {
			return errors.New("--add names an approver that the directory holds")
		}
		d.Approvers = append(d.Approvers, a)
	}
	for _, id := range remove {
		i := find(id)
		if i < 0 {
			return errors.New("--remove names an approver that the directory does not hold")
		}
		d.Approvers = slices.Delete(d.Approvers, i, i+1)
	}
	for _, s := range setKey {
		id, file, ok := strings.Cut(s, ":")
		if !ok || id == "" {
			return errors.New("--set-key is <id>:<pubfile>")
		}
		i := find(id)
		if i < 0 {
			return errors.New("--set-key names an approver that the directory does not hold")
		}
		key, err := readPubFile(file)
		if err != nil {
			return err
		}
		d.Approvers[i].PublicKey = key
	}
	sortApprovers(d.Approvers)
	return printDirectory(out, d)
}

func directoryAssemble(out io.Writer, path string, sigs []string) error {
	data, err := readFile("envelope", path)
	if err != nil {
		return err
	}
	_, body, err := directoryPayload(data)
	if err != nil {
		return err
	}
	if len(sigs) == 0 || len(sigs) > record.MaxSignatures {
		return fmt.Errorf("directory assemble needs one to %d --sig", record.MaxSignatures)
	}
	type signature struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}
	env := struct {
		PayloadType string      `json:"payloadType"`
		Payload     string      `json:"payload"`
		Signatures  []signature `json:"signatures"`
	}{PayloadType: approve.DirectoryPayloadType, Payload: base64.StdEncoding.EncodeToString(body)}
	for _, s := range sigs {
		id, b64, ok := strings.Cut(s, "=")
		raw, err := base64.StdEncoding.Strict().DecodeString(b64)
		if !ok || !idRE.MatchString(id) || err != nil || len(raw) != ed25519.SignatureSize {
			return errors.New("--sig is <id>=<standard base64 of a 64-byte signature>")
		}
		env.Signatures = append(env.Signatures, signature{id, b64})
	}
	enc, err := json.Marshal(env)
	if err != nil {
		return errors.New("the envelope cannot be encoded")
	}
	_, err = out.Write(append(enc, '\n'))
	return err
}
