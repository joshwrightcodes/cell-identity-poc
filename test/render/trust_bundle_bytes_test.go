package render

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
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
	_, derA := freshRoot(t, "dev.env.poc.internal")
	_, derB := freshRoot(t, "dev.env.poc.internal")
	state, held := heldRoots(t, derA, derB)
	var roots []*x509.Certificate
	for _, der := range [][]byte{derA, derB} {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, c)
	}
	for _, tc := range []struct{ component, configMap, namespace, deployment string }{
		{"cell-identity", "spire-trust-bundle", "cell-identity-system", "celld"},
		{"argocd-agent", "spire-trust-bundle-argocd-agent", "argocd", "argocd-agent"},
		{"mesh-view", "spire-trust-bundle-mesh-view", "mesh-view-system", "mesh-view"},
		{"otel-uplink", "spire-trust-bundle-otel-uplink", "observability-system", "otel-uplink"},
	} {
		t.Run(tc.component, func(t *testing.T) {
			t.Parallel()
			r := renderStubbed(t, struct{ component, configMap, namespace string }{tc.component, tc.configMap, tc.namespace}, state)
			if r.err != nil {
				t.Fatalf("render failed: %v\n%s", r.err, r.stderr)
			}
			objs := objectsIn(t, r.stdout)
			rendered := get[string](t, objs["ConfigMap "+tc.namespace+"/"+tc.configMap], "data", "bundle.crt")

			client := fake.NewSimpleClientset([]runtime.Object{
				&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: tc.namespace, Name: tc.configMap}, Data: map[string]string{"bundle.crt": "old"}},
				&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: tc.namespace, Name: tc.deployment}},
			}...)
			w := &keyset.BundleWriter{Client: client, Targets: []keyset.BundleTarget{
				{ConfigMap: types.NamespacedName{Namespace: tc.namespace, Name: tc.configMap}, Deployment: tc.deployment}}}
			if _, err := w.Write(context.Background(), roots); err != nil {
				t.Fatal(err)
			}
			cm, err := client.CoreV1().ConfigMaps(tc.namespace).Get(context.Background(), tc.configMap, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got := cm.Data["bundle.crt"]; got != rendered || got != held {
				t.Errorf("celld wrote %q, the render holds %q, want both %q", got, rendered, held)
			}
			dep, err := client.AppsV1().Deployments(tc.namespace).Get(context.Background(), tc.deployment, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte(rendered))
			if got := dep.Spec.Template.Annotations[keyset.RestartAnnotation]; got != hex.EncodeToString(digest[:]) {
				t.Errorf("celld set the restart annotation %q, want the SHA-256 of the rendered bundle %x", got, digest)
			}
			if tc.component == "cell-identity" {
				ann := get[map[string]any](t, objs["Deployment cell-identity-system/celld"], "spec", "template", "metadata", "annotations")
				if ann["poc.internal/trust-bundle-sha256"] != hex.EncodeToString(digest[:]) {
					t.Errorf("the pod template of celld carries the checksum %v, want %x", ann["poc.internal/trust-bundle-sha256"], digest)
				}
			}
		})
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
