package render

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
)

// TestTrustBundleBytesEqualCelld: for the same roots, the bundle of each render holds the bytes that celld writes, and the checksum
// of the celld pod template is the digest that celld puts into its restart annotation. A cell:up after celld wrote changes nothing.
func TestTrustBundleBytesEqualCelld(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d roots", n), func(t *testing.T) {
			t.Parallel()
			var ders [][]byte
			for range n {
				_, der := freshRoot(t, "dev.env.poc.internal")
				ders = append(ders, der)
			}
			slices.SortFunc(ders, func(a, b []byte) int { return strings.Compare(rootID(a), rootID(b)) })
			state, held := heldRoots(t, ders...)
			var sets map[string]json.RawMessage
			if err := json.Unmarshal([]byte(strings.TrimPrefix(state, "STUB_KEYSET_STATE=")), &sets); err != nil {
				t.Fatal(err)
			}
			var env struct{ Payload []byte }
			if err := json.Unmarshal(sets["env-roots"], &env); err != nil {
				t.Fatal(err)
			}
			var set keyset.Set
			if err := json.Unmarshal(env.Payload, &set); err != nil {
				t.Fatal(err)
			}
			for i, k := range set.Keys {
				der, err := base64.StdEncoding.DecodeString(k.Data)
				if err != nil {
					t.Fatal(err)
				}
				set.Keys[i].ID = rootID(der)
			}
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := keyset.Sign(set, "test", priv)
			if err != nil {
				t.Fatal(err)
			}
			h, _, err := keyset.Parse(signed)
			if err != nil {
				t.Fatal(err)
			}
			roots, err := keyset.Roots(h)
			if err != nil || len(roots) != n {
				t.Fatalf("keyset.Roots gives %d roots, error %v, want %d", len(roots), err, n)
			}
			for _, tc := range []struct{ component, configMap, namespace, deployment string }{
				{"cell-identity", "spire-trust-bundle", "cell-identity-system", "celld"},
				{"argocd-agent", "spire-trust-bundle-argocd-agent", "argocd", "argocd-agent"},
				{"mesh-view", "spire-trust-bundle-mesh-view", "mesh-view-system", "mesh-view"},
				{"otel-uplink", "spire-trust-bundle-otel-uplink", "observability-system", "otel-uplink"},
			} {
				t.Run(tc.component, func(t *testing.T) {
					t.Parallel()
					checkBundleBytes(t, tc.component, tc.configMap, tc.namespace, tc.deployment, state, held, roots)
				})
			}
		})
	}
}

// rootID is the key ID that a key set holds for a root: the first 16 hex digits of the SHA-256 of its DER.
func rootID(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])[:16]
}

func checkBundleBytes(t *testing.T, component, configMap, namespace, deployment, state, held string, roots []*x509.Certificate) {
	t.Helper()
	r := renderStubbed(t, struct{ component, configMap, namespace string }{component, configMap, namespace}, state)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	objs := objectsIn(t, r.stdout)
	rendered := get[string](t, objs["ConfigMap "+namespace+"/"+configMap], "data", "bundle.crt")

	client := fake.NewSimpleClientset([]runtime.Object{
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: configMap}, Data: map[string]string{"bundle.crt": "old"}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: deployment}},
	}...)
	w := &keyset.BundleWriter{Client: client, Targets: []keyset.BundleTarget{
		{ConfigMap: types.NamespacedName{Namespace: namespace, Name: configMap}, Deployment: deployment}}}
	if _, err := w.Write(context.Background(), roots); err != nil {
		t.Fatal(err)
	}
	cm, err := client.CoreV1().ConfigMaps(namespace).Get(context.Background(), configMap, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := cm.Data["bundle.crt"]; got != rendered || got != held {
		t.Errorf("celld wrote %q, the render holds %q, want both %q", got, rendered, held)
	}
	dep, err := client.AppsV1().Deployments(namespace).Get(context.Background(), deployment, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(rendered))
	if got := dep.Spec.Template.Annotations[keyset.RestartAnnotation]; got != hex.EncodeToString(digest[:]) {
		t.Errorf("celld set the restart annotation %q, want the SHA-256 of the rendered bundle %x", got, digest)
	}
	if component == "cell-identity" {
		ann := get[map[string]any](t, objs["Deployment cell-identity-system/celld"], "spec", "template", "metadata", "annotations")
		if ann["poc.internal/trust-bundle-sha256"] != hex.EncodeToString(digest[:]) {
			t.Errorf("the pod template of celld carries the checksum %v, want %x", ann["poc.internal/trust-bundle-sha256"], digest)
		}
	}
}

// TestLiveTrustBundleEndsWithOneLineBreak: without a held set the bundle is the live one, with the one trailing line break of the
// PEM that celld writes.
func TestLiveTrustBundleEndsWithOneLineBreak(t *testing.T) {
	t.Parallel()
	r := renderCellIdentity(t)
	if r.err != nil {
		t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
	}
	got := get[string](t, objectsIn(t, r.stdout)["ConfigMap cell-identity-system/spire-trust-bundle"], "data", "bundle.crt")
	if want := strings.TrimRight(r.bundle, "\n") + "\n"; got != want {
		t.Errorf("the live bundle is %q, want %q", got, want)
	}
}
