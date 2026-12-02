package keyset

import (
	"bytes"
	"crypto/x509"
	"log/slog"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

var bundleTargets = []BundleTarget{
	{ConfigMap: types.NamespacedName{Namespace: "argocd", Name: "spire-trust-bundle-argocd-agent"}, Deployment: "argocd-agent"},
	{ConfigMap: types.NamespacedName{Namespace: "mesh-view-system", Name: "spire-trust-bundle-mesh-view"}, Deployment: "mesh-view"},
	{ConfigMap: types.NamespacedName{Namespace: "cell-identity-system", Name: "spire-trust-bundle"}, Deployment: "celld"},
}

func testRoots(t *testing.T) []*x509.Certificate {
	t.Helper()
	h := heldOf(t, envelope(t, rootsSet(ver(1, 1), "", goodRoot(t)), rec(0)))
	roots, err := Roots(*h)
	if err != nil {
		t.Fatal(err)
	}
	return roots
}

func bundleObjects(data string, targets ...BundleTarget) []runtime.Object {
	var out []runtime.Object
	for _, t := range targets {
		out = append(out,
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: t.ConfigMap.Namespace, Name: t.ConfigMap.Name}, Data: map[string]string{BundleKey: data, "other": "kept"}},
			&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: t.ConfigMap.Namespace, Name: t.Deployment}})
	}
	return out
}

// verbs lists "verb resource/name" of the writes and reads of the fake clientset.
func verbs(c *fake.Clientset) []string {
	var out []string
	for _, a := range c.Actions() {
		name := ""
		switch x := a.(type) {
		case clienttesting.GetAction:
			name = x.GetName()
		case clienttesting.PatchAction:
			name = x.GetName()
		case clienttesting.UpdateAction:
			name = x.GetObject().(metav1.Object).GetName()
		}
		out = append(out, a.GetVerb()+" "+a.GetResource().Resource+"/"+name)
	}
	return out
}

func TestTrustBundleRestartsOwner(t *testing.T) {
	roots := testRoots(t)
	pem := string(PEM(roots))
	t.Run("changed_patches_owner", func(t *testing.T) {
		c := fake.NewClientset(bundleObjects("old", bundleTargets...)...)
		w := &BundleWriter{Client: c, Targets: bundleTargets}
		n, err := w.Write(t.Context(), roots)
		if err != nil || n != 3 {
			t.Fatalf("Write: %d, %v", n, err)
		}
		for _, tg := range bundleTargets {
			cm, _ := c.CoreV1().ConfigMaps(tg.ConfigMap.Namespace).Get(t.Context(), tg.ConfigMap.Name, metav1.GetOptions{})
			if cm.Data[BundleKey] != pem || cm.Data["other"] != "kept" {
				t.Fatalf("%s: %v", tg.ConfigMap, cm.Data)
			}
			d, _ := c.AppsV1().Deployments(tg.ConfigMap.Namespace).Get(t.Context(), tg.Deployment, metav1.GetOptions{})
			if got := d.Spec.Template.Annotations[RestartAnnotation]; len(got) != 64 {
				t.Fatalf("%s: annotation %q", tg.Deployment, got)
			}
		}
		for _, a := range c.Actions() {
			if p, ok := a.(clienttesting.PatchAction); ok && !strings.Contains(string(p.GetPatch()), RestartAnnotation) {
				t.Fatalf("patch %s", p.GetPatch())
			}
		}
	})
	t.Run("unchanged_patches_once", func(t *testing.T) {
		c := fake.NewClientset(bundleObjects(pem, bundleTargets...)...)
		w := &BundleWriter{Client: c, Targets: bundleTargets}
		if n, err := w.Write(t.Context(), roots); err != nil || n != 0 {
			t.Fatalf("Write: %d, %v", n, err)
		}
		for _, v := range verbs(c) {
			if strings.HasPrefix(v, "update ") {
				t.Fatalf("unchanged bundles caused %q", v)
			}
		}
		patches := 0
		for _, v := range verbs(c) {
			if strings.HasPrefix(v, "patch ") {
				patches++
			}
		}
		if patches != len(bundleTargets) {
			t.Fatalf("first write patched %d owners, want %d", patches, len(bundleTargets))
		}
		base := len(c.Actions())
		if _, err := w.Write(t.Context(), roots); err != nil {
			t.Fatal(err)
		}
		for _, v := range verbs(c)[base:] {
			if !strings.HasPrefix(v, "get ") {
				t.Fatalf("a second write of the same roots caused %q", v)
			}
		}
	})
	t.Run("order_of_targets", func(t *testing.T) {
		c := fake.NewClientset(bundleObjects("old", bundleTargets...)...)
		w := &BundleWriter{Client: c, Targets: bundleTargets}
		if _, err := w.Write(t.Context(), roots); err != nil {
			t.Fatal(err)
		}
		var patched []string
		for _, a := range c.Actions() {
			if p, ok := a.(clienttesting.PatchAction); ok {
				patched = append(patched, p.GetName())
			}
		}
		if got := strings.Join(patched, ","); got != "argocd-agent,mesh-view,celld" {
			t.Fatalf("patch order %s, want the order of the targets with celld last", got)
		}
		// Every ConfigMap is written before the first owner restarts.
		lastUpdate, firstPatch := -1, -1
		for i, a := range c.Actions() {
			switch a.GetVerb() {
			case "update":
				lastUpdate = i
			case "patch":
				if firstPatch < 0 {
					firstPatch = i
				}
			}
		}
		if lastUpdate > firstPatch {
			t.Fatalf("an owner restarted before the last bundle was written: %v", verbs(c))
		}
	})
	t.Run("missing_target_logged", func(t *testing.T) {
		var logs bytes.Buffer
		c := fake.NewClientset(bundleObjects("old", bundleTargets[1:]...)...)
		w := &BundleWriter{Client: c, Targets: bundleTargets, Log: slog.New(slog.NewJSONHandler(&logs, nil))}
		n, err := w.Write(t.Context(), roots)
		if err != nil || n != 2 {
			t.Fatalf("Write: %d, %v", n, err)
		}
		if !strings.Contains(logs.String(), "trust_bundle_target_missing") || !strings.Contains(logs.String(), "spire-trust-bundle-argocd-agent") {
			t.Fatalf("log %s", logs.String())
		}
	})
}

func TestTrustBundleMissingDeploymentLogged(t *testing.T) {
	var logs bytes.Buffer
	objs := bundleObjects("old", bundleTargets[1:]...)
	objs = append(objs, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "argocd", Name: "spire-trust-bundle-argocd-agent"}, Data: map[string]string{BundleKey: "old"}})
	c := fake.NewClientset(objs...)
	w := &BundleWriter{Client: c, Targets: bundleTargets, Log: slog.New(slog.NewJSONHandler(&logs, nil))}
	n, err := w.Write(t.Context(), testRoots(t))
	if err != nil || n != 3 {
		t.Fatalf("Write: %d, %v", n, err)
	}
	if !strings.Contains(logs.String(), "trust_bundle_target_missing") || !strings.Contains(logs.String(), "argocd-agent") {
		t.Fatalf("log %s", logs.String())
	}
	d, _ := c.AppsV1().Deployments("cell-identity-system").Get(t.Context(), "celld", metav1.GetOptions{})
	if d.Spec.Template.Annotations[RestartAnnotation] == "" {
		t.Fatal("a missing owner stopped the other restarts")
	}
}

func TestTrustBundleRetriesFailedPatch(t *testing.T) {
	roots := testRoots(t)
	c := fake.NewClientset(bundleObjects("old", bundleTargets[:1]...)...)
	fail := true
	c.PrependReactor("patch", "deployments", func(clienttesting.Action) (bool, runtime.Object, error) {
		if fail {
			return true, nil, errTest
		}
		return false, nil, nil
	})
	w := &BundleWriter{Client: c, Targets: bundleTargets[:1]}
	if _, err := w.Write(t.Context(), roots); err == nil {
		t.Fatal("a failed patch is no error")
	}
	fail = false
	if n, err := w.Write(t.Context(), roots); err != nil || n != 0 {
		t.Fatalf("retry: %d, %v", n, err)
	}
	d, _ := c.AppsV1().Deployments("argocd").Get(t.Context(), "argocd-agent", metav1.GetOptions{})
	if d.Spec.Template.Annotations[RestartAnnotation] == "" {
		t.Fatal("the owner of a written bundle never restarted")
	}
}

type testErr string

func (e testErr) Error() string { return string(e) }

const errTest = testErr("api down")

func TestTrustBundleTargetsOnly(t *testing.T) {
	objs := bundleObjects("old", bundleTargets...)
	objs = append(objs, bundleObjects("untouched", BundleTarget{
		ConfigMap:  types.NamespacedName{Namespace: "argocd", Name: "spire-trust-bundle-other"},
		Deployment: "other",
	})...)
	c := fake.NewClientset(objs...)
	w := &BundleWriter{Client: c, Targets: bundleTargets}
	if _, err := w.Write(t.Context(), testRoots(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(t.Context(), testRoots(t)); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, tg := range bundleTargets {
		allowed["configmaps/"+tg.ConfigMap.Name] = true
		allowed["deployments/"+tg.Deployment] = true
	}
	for _, a := range c.Actions() {
		name := ""
		switch x := a.(type) {
		case clienttesting.GetAction:
			name = x.GetName()
		case clienttesting.PatchAction:
			name = x.GetName()
		case clienttesting.UpdateAction:
			name = x.GetObject().(metav1.Object).GetName()
		}
		key := a.GetResource().Resource + "/" + name
		if !allowed[key] {
			t.Fatalf("%s %s is outside the targets", a.GetVerb(), key)
		}
		switch a.GetResource().Resource {
		case "configmaps":
			if v := a.GetVerb(); v != "get" && v != "update" {
				t.Fatalf("verb %s on %s", v, key)
			}
		case "deployments":
			if a.GetVerb() != "patch" {
				t.Fatalf("verb %s on %s", a.GetVerb(), key)
			}
		}
	}
	cm, _ := c.CoreV1().ConfigMaps("argocd").Get(t.Context(), "spire-trust-bundle-other", metav1.GetOptions{})
	if cm.Data[BundleKey] != "untouched" {
		t.Fatal("a ConfigMap outside the targets changed")
	}
}

func TestParseTargets(t *testing.T) {
	got, err := ParseTargets("cell-identity-system/spire-trust-bundle=celld,argocd/spire-trust-bundle-argocd-agent=argocd-agent")
	if err != nil || len(got) != 2 || got[1].Deployment != "argocd-agent" || got[0].ConfigMap.Namespace != "cell-identity-system" {
		t.Fatalf("%+v, %v", got, err)
	}
	for _, bad := range []string{"", "a/b", "a/b=", "=c", "a=b", "a/b=c,a/b=d", "a/b/c=d", "a/b=c=d"} {
		if _, err := ParseTargets(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// A restart between the ConfigMap update and the owner patch must not lose the owner restart.
func TestTrustBundleRestartAfterCrash(t *testing.T) {
	tg := bundleTargets[0]
	c := fake.NewClientset(bundleObjects("old", tg)...)
	roots := testRoots(t)
	cm, _ := c.CoreV1().ConfigMaps(tg.ConfigMap.Namespace).Get(t.Context(), tg.ConfigMap.Name, metav1.GetOptions{})
	cm.Data[BundleKey] = string(PEM(roots))
	if _, err := c.CoreV1().ConfigMaps(tg.ConfigMap.Namespace).Update(t.Context(), cm, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	w := &BundleWriter{Client: c, Targets: []BundleTarget{tg}}
	if _, err := w.Write(t.Context(), roots); err != nil {
		t.Fatal(err)
	}
	d, _ := c.AppsV1().Deployments(tg.ConfigMap.Namespace).Get(t.Context(), tg.Deployment, metav1.GetOptions{})
	if d.Spec.Template.Annotations[RestartAnnotation] == "" {
		t.Fatalf("no owner patch after the restart: %v", verbs(c))
	}
}
