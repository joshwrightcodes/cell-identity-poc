package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)

func runOK(t *testing.T, args []string, stdin string) string {
	t.Helper()
	var out bytes.Buffer
	if code := execute(args, strings.NewReader(stdin), &out, func() time.Time { return testNow }); code != 0 {
		t.Fatalf("pkigen %v: exit %d: %s", args, code, out.String())
	}
	return out.String()
}

// runFail returns the error message of the one JSON line that a failed run prints.
func runFail(t *testing.T, args []string, stdin string) string {
	t.Helper()
	var out bytes.Buffer
	if code := execute(args, strings.NewReader(stdin), &out, func() time.Time { return testNow }); code == 0 {
		t.Fatalf("pkigen %v: expected a failure, got: %s", args, out.String())
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected one output line, got %d: %q", len(lines), out.String())
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatalf("error line is not JSON: %v: %q", err, lines[0])
	}
	if rec["level"] != "ERROR" {
		t.Fatalf("error line has level %v", rec["level"])
	}
	msg, _ := rec["error"].(string)
	return msg
}

// parseBundle checks the block order (key, then certificate) and returns both.
func parseBundle(t *testing.T, s string) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	rest := []byte(s)
	var blocks []*pem.Block
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		blocks = append(blocks, b)
	}
	if strings.TrimSpace(string(rest)) != "" {
		t.Fatalf("trailing data after the PEM blocks: %q", rest)
	}
	if len(blocks) != 2 || blocks[0].Type != "EC PRIVATE KEY" || blocks[1].Type != "CERTIFICATE" {
		t.Fatalf("expected EC PRIVATE KEY then CERTIFICATE, got %d blocks", len(blocks))
	}
	key, err := x509.ParseECPrivateKey(blocks[0].Bytes)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(blocks[1].Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func certOnly(t *testing.T, s string) string {
	t.Helper()
	_, c := parseBundle(t, s)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func checkCA(t *testing.T, c *x509.Certificate, trustDomain string, days int) {
	t.Helper()
	if !c.BasicConstraintsValid || !c.IsCA {
		t.Fatal("certificate is not a CA")
	}
	if c.MaxPathLen != -1 || c.MaxPathLenZero {
		t.Fatalf("certificate has a path length limit: MaxPathLen=%d MaxPathLenZero=%v", c.MaxPathLen, c.MaxPathLenZero)
	}
	if c.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Fatalf("key usage is %v, want certSign|cRLSign", c.KeyUsage)
	}
	if len(c.ExtKeyUsage) != 0 {
		t.Fatalf("CA has extended key usages %v", c.ExtKeyUsage)
	}
	if len(c.URIs) != 1 || c.URIs[0].String() != "spiffe://"+trustDomain {
		t.Fatalf("URI SANs are %v, want spiffe://%s", c.URIs, trustDomain)
	}
	if len(c.DNSNames)+len(c.IPAddresses)+len(c.EmailAddresses) != 0 {
		t.Fatal("certificate has SANs other than the SPIFFE URI")
	}
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("public key is %T, want ECDSA P-256", c.PublicKey)
	}
	if c.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Fatalf("signature algorithm is %v", c.SignatureAlgorithm)
	}
	if want := testNow.Add(-time.Minute); !c.NotBefore.Equal(want) {
		t.Fatalf("NotBefore is %v, want %v", c.NotBefore, want)
	}
	if want := testNow.Add(time.Duration(days) * 24 * time.Hour); !c.NotAfter.Equal(want) {
		t.Fatalf("NotAfter is %v, want %v", c.NotAfter, want)
	}
	if len(c.SubjectKeyId) == 0 {
		t.Fatal("certificate has no subject key ID")
	}
}

func TestRootIsSelfSignedCA(t *testing.T) {
	key, cert := parseBundle(t, runOK(t, []string{"root"}, ""))
	checkCA(t, cert, "dev.env.poc.internal", 365)
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Fatalf("root is not self-signed: %v", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("root key does not match the certificate")
	}
}

func TestIntermediateChainVerifies(t *testing.T) {
	root := runOK(t, []string{"root"}, "")
	_, rootCert := parseBundle(t, root)
	interKey, inter := parseBundle(t, runOK(t, []string{"intermediate", "--days", "30"}, root))
	checkCA(t, inter, "dev.env.poc.internal", 30)
	if !interKey.PublicKey.Equal(inter.PublicKey) {
		t.Fatal("intermediate key does not match the certificate")
	}
	if !bytes.Equal(inter.AuthorityKeyId, rootCert.SubjectKeyId) {
		t.Fatal("intermediate authority key ID does not name the root")
	}
	if bytes.Equal(inter.RawSubject, rootCert.RawSubject) {
		t.Fatal("intermediate and root have the same subject")
	}

	// A CA below the intermediate stands in for SPIRE's own CA, and a leaf sits below that.
	// This only verifies when the intermediate has no path length limit.
	spireKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spireTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "spire ca"},
		NotBefore: testNow, NotAfter: testNow.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	spireDER, err := x509.CreateCertificate(rand.Reader, spireTmpl, inter, &spireKey.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}
	spireCA, _ := x509.ParseCertificate(spireDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: testNow, NotAfter: testNow.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, URIs: inter.URIs,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, spireCA, &leafKey.PublicKey, spireKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	inters := x509.NewCertPool()
	inters.AddCert(inter)
	inters.AddCert(spireCA)
	opts := x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: testNow.Add(time.Minute), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	if _, err := leaf.Verify(opts); err != nil {
		t.Fatalf("leaf below the intermediate does not verify: %v", err)
	}

	// The same check as SPIRE's disk UpstreamAuthority: the intermediate verifies against the root bundle.
	if _, err := inter.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: testNow.Add(time.Minute)}); err != nil {
		t.Fatalf("intermediate does not verify against the root with default key usages: %v", err)
	}
}

func TestTrustDomainFlag(t *testing.T) {
	root := runOK(t, []string{"root", "--trust-domain", "mgmt.poc.internal"}, "")
	_, rc := parseBundle(t, root)
	checkCA(t, rc, "mgmt.poc.internal", 365)
	_, ic := parseBundle(t, runOK(t, []string{"intermediate", "--trust-domain", "mgmt.poc.internal"}, root))
	checkCA(t, ic, "mgmt.poc.internal", 30)
}

func TestRootDaysFlag(t *testing.T) {
	_, c := parseBundle(t, runOK(t, []string{"root", "--days", "10"}, ""))
	checkCA(t, c, "dev.env.poc.internal", 10)
}

func TestCertPrintsOnlyTheCertificate(t *testing.T) {
	root := runOK(t, []string{"root"}, "")
	got := runOK(t, []string{"cert"}, root)
	if got != certOnly(t, root) {
		t.Fatalf("cert printed %q", got)
	}
	if strings.Contains(got, "PRIVATE KEY") {
		t.Fatal("cert printed a private key")
	}
}

func TestKeyPrintsOnlyTheKey(t *testing.T) {
	root := runOK(t, []string{"root"}, "")
	want, _ := parseBundle(t, root)
	got := runOK(t, []string{"key"}, root)
	b, rest := pem.Decode([]byte(got))
	if b == nil || b.Type != "EC PRIVATE KEY" || strings.TrimSpace(string(rest)) != "" {
		t.Fatalf("key printed %q", got)
	}
	k, err := x509.ParseECPrivateKey(b.Bytes)
	if err != nil || !k.Equal(want) {
		t.Fatalf("key printed another key: %v", err)
	}
}

func TestFailures(t *testing.T) {
	root := runOK(t, []string{"root", "--days", "20"}, "")
	otherKey, _ := parseBundle(t, runOK(t, []string{"root"}, ""))
	otherKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustMarshal(t, otherKey)}))
	keyOnly := root[:strings.Index(root, "-----BEGIN CERTIFICATE-----")]
	rootKeyB64 := strings.Split(keyOnly, "\n")[1]
	mgmtRoot := runOK(t, []string{"root", "--trust-domain", "mgmt.poc.internal"}, "")

	cases := []struct {
		name  string
		args  []string
		stdin string
		want  string
	}{
		{"no command", nil, "", "usage"},
		{"unknown command", []string{"leaf"}, "", "unknown command"},
		{"bad flag", []string{"root", "--nope"}, "", "flag"},
		{"extra argument", []string{"root", "extra"}, "", "unexpected argument"},
		{"zero days", []string{"root", "--days", "0"}, "", "--days"},
		{"bad trust domain", []string{"root", "--trust-domain", "Bad Domain"}, "", "trust domain"},
		{"trust domain with scheme", []string{"root", "--trust-domain", "spiffe://x"}, "", "trust domain"},
		{"empty stdin", []string{"intermediate"}, "", "no PEM"},
		{"garbage stdin", []string{"intermediate"}, "hello", "no PEM"},
		{"key only", []string{"intermediate"}, keyOnly, "CERTIFICATE"},
		{"cert only", []string{"intermediate"}, certOnly(t, root), "EC PRIVATE KEY"},
		{"wrong key", []string{"intermediate"}, otherKeyPEM + certOnly(t, root), "does not match"},
		{"outlives root", []string{"intermediate", "--days", "30"}, root, "outlive"},
		{"trailing data", []string{"intermediate"}, root + "junk", "trailing"},
		{"three blocks", []string{"intermediate"}, root + certOnly(t, root), "two PEM blocks"},
		{"cert from empty stdin", []string{"cert"}, "", "no PEM"},
		{"root of another trust domain", []string{"intermediate", "--days", "10"}, mgmtRoot, "URI SAN"},
		{"intermediate trust domain differs from root", []string{"intermediate", "--days", "10", "--trust-domain", "mgmt.poc.internal"}, root, "URI SAN"},
		{"key from cert only", []string{"key"}, certOnly(t, root), "EC PRIVATE KEY"},
		{"cert takes no flags", []string{"cert", "--days", "3"}, root, "flag"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := runFail(t, tc.args, tc.stdin)
			if !strings.Contains(msg, tc.want) {
				t.Fatalf("error %q does not contain %q", msg, tc.want)
			}
			if strings.Contains(msg, rootKeyB64) || strings.Contains(msg, "PRIVATE KEY-----") {
				t.Fatal("error message carries key material")
			}
		})
	}
}

func TestIntermediateRejectsNonCARoot(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: testNow, NotAfter: testNow.Add(400 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	in := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustMarshal(t, key)})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if msg := runFail(t, []string{"intermediate"}, in); !strings.Contains(msg, "not a CA") {
		t.Fatalf("error %q", msg)
	}
}

func mustMarshal(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	b, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTrustBundleAcceptsCACertificates(t *testing.T) {
	root := certOnly(t, runOK(t, []string{"root"}, ""))
	inter := certOnly(t, runOK(t, []string{"intermediate"}, runOK(t, []string{"root"}, "")))
	out := runOK(t, []string{"trust-bundle"}, root+"\n"+inter)
	if strings.Count(out, "-----BEGIN CERTIFICATE-----") != 2 || out != root+inter {
		t.Fatalf("output is %q, want both certificates in order", out)
	}
}

func TestTrustBundleRejects(t *testing.T) {
	root := certOnly(t, runOK(t, []string{"root"}, ""))
	other := certOnly(t, runOK(t, []string{"root", "--trust-domain", "rogue.example"}, ""))
	bundle := runOK(t, []string{"root"}, "")
	expired := certOnly(t, runOK(t, []string{"root", "--days", "1"}, ""))
	cases := []struct {
		name, args, stdin, want string
	}{
		{"empty input", "", "", "no certificate"},
		{"other text", "", root + "not a certificate\n", "other than PEM certificates"},
		{"private key block", "", bundle, "other than PEM certificates"},
		{"other trust domain", "", other, "want spiffe://dev.env.poc.internal"},
		{"trust domain flag", "--trust-domain rogue.example", root, "want spiffe://rogue.example"},
		{"garbage certificate", "", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "parse certificate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"trust-bundle"}, strings.Fields(tc.args)...)
			if out := runFail(t, args, tc.stdin); !strings.Contains(out, tc.want) {
				t.Fatalf("error %q does not contain %q", out, tc.want)
			}
		})
	}
	t.Run("expired", func(t *testing.T) {
		var out strings.Builder
		later := func() time.Time { return testNow.Add(48 * time.Hour) }
		if code := execute([]string{"trust-bundle"}, strings.NewReader(expired), &out, later); code == 0 || !strings.Contains(out.String(), "not valid at") {
			t.Fatalf("exit %d, output %q", code, out.String())
		}
	})
	t.Run("not a CA", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		td, _ := url.Parse("spiffe://dev.env.poc.internal")
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour), URIs: []*url.URL{td}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		if out := runFail(t, []string{"trust-bundle"}, leaf); !strings.Contains(out, "not a CA") {
			t.Fatalf("error %q", out)
		}
	})
}

// info prints the facts that pki:rotate-intermediate and cell:verify compare: the subject key ID
// in the hex form of SPIRE, and NotAfter.
func TestInfoPrintsSubjectKeyIDAndExpiry(t *testing.T) {
	root := runOK(t, []string{"root"}, "")
	inter := runOK(t, []string{"intermediate", "--days", "30"}, root)
	_, cert := parseBundle(t, inter)
	out := runOK(t, []string{"info"}, certOnly(t, inter))
	var got struct {
		SubjectKeyID string `json:"subject_key_id"`
		NotAfter     string `json:"not_after"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("info output %q is not JSON: %v", out, err)
	}
	if want := fmt.Sprintf("%x", cert.SubjectKeyId); got.SubjectKeyID != want || want == "" {
		t.Fatalf("subject_key_id %q, want %q", got.SubjectKeyID, want)
	}
	if want := cert.NotAfter.UTC().Format(time.RFC3339); got.NotAfter != want {
		t.Fatalf("not_after %q, want %q", got.NotAfter, want)
	}
	for name, in := range map[string]string{"empty": "", "a bundle": inter, "two certificates": certOnly(t, inter) + certOnly(t, root)} {
		if msg := runFail(t, []string{"info"}, in); !strings.Contains(msg, "one CERTIFICATE") {
			t.Fatalf("%s: error %q does not ask for one CERTIFICATE block", name, msg)
		}
	}
}

// verify succeeds only when the first certificate signed the second, and prints no key.
func TestVerifyChecksTheSignature(t *testing.T) {
	root := runOK(t, []string{"root"}, "")
	other := runOK(t, []string{"root"}, "")
	inter := runOK(t, []string{"intermediate", "--days", "30"}, root)
	chain := certOnly(t, root) + certOnly(t, inter)
	if out := runOK(t, []string{"verify"}, chain); strings.TrimSpace(out) != `{"verified":true}` {
		t.Fatalf("verify printed %q", out)
	}
	for name, tc := range map[string]struct{ in, want string }{
		"another root":    {certOnly(t, other) + certOnly(t, inter), "did not sign"},
		"reversed":        {certOnly(t, inter) + certOnly(t, root), "not a self-signed root"},
		"one certificate": {certOnly(t, root), "exactly two"},
		"three":           {chain + certOnly(t, root), "exactly two"},
		"a bundle":        {inter + certOnly(t, root), "CERTIFICATE blocks only"},
		"empty":           {"", "exactly two"},
	} {
		if msg := runFail(t, []string{"verify"}, tc.in); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: error %q, want %q", name, msg, tc.want)
		}
	}
	late := func() time.Time { return testNow.AddDate(2, 0, 0) }
	var out bytes.Buffer
	if code := execute([]string{"verify"}, strings.NewReader(chain), &out, late); code == 0 || !strings.Contains(out.String(), "not valid now") {
		t.Fatalf("an expired certificate: exit %d, %s", code, out.String())
	}
}

// verifyCert makes a certificate for the verify tests. parent and parentKey are nil for a self-signed certificate.
func verifyCert(t *testing.T, cn string, ca bool, usage x509.KeyUsage, notAfter time.Time, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, subjectOf *x509.Certificate) (string, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: testNow.Add(-time.Hour),
		NotAfter: notAfter, KeyUsage: usage, IsCA: ca, BasicConstraintsValid: true}
	signer, signKey := tmpl, key
	if parent != nil {
		signer, signKey = parent, parentKey
	}
	if subjectOf != nil {
		signer = &x509.Certificate{Subject: subjectOf.Subject, SubjectKeyId: subjectOf.SubjectKeyId}
		if parent == nil {
			signKey = key
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), c, key
}

// TestVerifyRefusesWeakChains: verify refuses a child that is not a CA or may not sign, an issuer name that is not the root subject, a
// root that is not self-signed, and a root or a child outside its validity.
func TestVerifyRefusesWeakChains(t *testing.T) {
	t.Parallel()
	const ca = x509.KeyUsageCertSign
	future := testNow.Add(24 * time.Hour)
	rootPEM, root, rootKey := verifyCert(t, "root", true, ca, future, nil, nil, nil)
	okChild, _, _ := verifyCert(t, "child", true, ca, future, root, rootKey, nil)
	if out := runOK(t, []string{"verify"}, rootPEM+okChild); strings.TrimSpace(out) != `{"verified":true}` {
		t.Fatalf("a valid chain printed %q", out)
	}
	leaf, _, _ := verifyCert(t, "leaf", false, x509.KeyUsageDigitalSignature, future, root, rootKey, nil)
	noSign, _, _ := verifyCert(t, "nosign", true, x509.KeyUsageCRLSign, future, root, rootKey, nil)
	_, other, otherKey := verifyCert(t, "other", true, ca, future, nil, nil, nil)
	// A child that other signed but that names root as its issuer: the signature check fails.
	named, _, _ := verifyCert(t, "named", true, ca, future, other, otherKey, root)
	// A child that root signed but whose issuer name is another CA.
	wrongIssuer, _, _ := verifyCert(t, "wrong", true, ca, future, root, rootKey, other)
	// A root whose issuer is another CA: not self-signed.
	notSelfRoot, _, _ := verifyCert(t, "notself", true, ca, future, other, otherKey, nil)
	expiredRoot, expRoot, expKey := verifyCert(t, "expired", true, ca, testNow.Add(-time.Minute), nil, nil, nil)
	childOfExpired, _, _ := verifyCert(t, "child", true, ca, future, expRoot, expKey, nil)
	nonCARoot, nonCA, nonCAKey := verifyCert(t, "nonca", false, x509.KeyUsageDigitalSignature, future, nil, nil, nil)
	childOfNonCA, _, _ := verifyCert(t, "child", true, ca, future, nonCA, nonCAKey, nil)
	for name, tc := range map[string]struct{ in, want string }{
		"a leaf child":                   {rootPEM + leaf, "second certificate is not a CA"},
		"a child with no cert sign":      {rootPEM + noSign, "second certificate is not a CA"},
		"signed by another root":         {rootPEM + named, "did not sign"},
		"an issuer name mismatch":        {rootPEM + wrongIssuer, "issuer of the second certificate"},
		"a root that is not self-signed": {notSelfRoot + okChild, "not a self-signed root"},
		"an expired root":                {expiredRoot + childOfExpired, "first certificate is not valid now"},
		"a root that is no CA":           {nonCARoot + childOfNonCA, "first certificate is not a CA"},
	} {
		if msg := runFail(t, []string{"verify"}, tc.in); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: error %q, want %q", name, msg, tc.want)
		}
	}
}
