package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/executor"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

func pinEnvelope(t *testing.T, counter uint64) []byte {
	t.Helper()
	k := func(b byte) ed25519.PublicKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	}
	d := approve.Directory{Env: "dev", Version: bundle.Version{Epoch: 1, Counter: counter}, Approvers: []approve.Approver{
		{ID: "approver-a", Roles: []string{approve.RolePlatform}, PublicKey: k(1)},
		{ID: "approver-b", Roles: []string{approve.RoleApp}, PublicKey: k(2)},
	}}
	env, err := approve.SignDirectory(d, approve.KeyIDMgmt, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// statusWith runs celld with the client and returns the first status it makes.
func statusWith(t *testing.T, client kubernetes.Interface, args []string) (op.Status, string) {
	t.Helper()
	var mu sync.Mutex
	var got executor.StreamConfig
	d := testDeps(testTelemetry(discard()))
	d.kubeClient = func() (kubernetes.Interface, error) { return client, nil }
	d.streamRun = func(ctx context.Context, cfg executor.StreamConfig) error {
		mu.Lock()
		got = cfg
		mu.Unlock()
		return blockingStream(ctx, cfg)
	}
	_, addr := serveWorkloadAPI(t)
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", addr)
	ctx, cancel := context.WithCancel(t.Context())
	out := &syncBuffer{}
	done := make(chan int, 1)
	go func() { done <- execute(ctx, args, out, d) }()
	waitForLines(t, out, "watching the workload api", 1)
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	return got.Status(), out.String()
}

func TestCelldApprovalFlags(t *testing.T) {
	pin := filepath.Join(t.TempDir(), "directory.json")
	if err := os.WriteFile(pin, append(pinEnvelope(t, 1), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := []string{"--approvers-pin", pin, "--approval-state-configmap", "cell-ops-system/approval-state"}

	t.Run("pin seeds the state", func(t *testing.T) {
		client := fake.NewClientset()
		st, _ := statusWith(t, client, append(validArgs(t), flags...))
		if st.Approvers != (bundle.Version{Epoch: 1, Counter: 1}) {
			t.Fatalf("status approvers %+v, want 1.1", st.Approvers)
		}
		cm, err := client.CoreV1().ConfigMaps("cell-ops-system").Get(t.Context(), "approval-state", metav1.GetOptions{})
		if err != nil || cm.Data["directory.json"] != string(pinEnvelope(t, 1)) {
			t.Fatalf("approval state %+v, %v", cm, err)
		}
	})
	t.Run("no pin file starts with no directory", func(t *testing.T) {
		client := fake.NewClientset()
		missing := filepath.Join(t.TempDir(), "absent.json")
		st, out := statusWith(t, client, append(validArgs(t), "--approvers-pin", missing, "--approval-state-configmap", "cell-ops-system/approval-state"))
		if st.Approvers != (bundle.Version{}) {
			t.Fatalf("status approvers %+v, want none", st.Approvers)
		}
		if !bytes.Contains([]byte(out), []byte("no approvers pin")) {
			t.Fatalf("no log line about the absent pin: %s", out)
		}
	})
	t.Run("empty pin file starts with no directory", func(t *testing.T) {
		empty := filepath.Join(t.TempDir(), "directory.json")
		if err := os.WriteFile(empty, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		st, _ := statusWith(t, fake.NewClientset(), append(validArgs(t), "--approvers-pin", empty, "--approval-state-configmap", "cell-ops-system/approval-state"))
		if st.Approvers != (bundle.Version{}) {
			t.Fatalf("status approvers %+v, want none", st.Approvers)
		}
	})
	t.Run("without the flags there is no approval state", func(t *testing.T) {
		client := fake.NewClientset()
		st, _ := statusWith(t, client, validArgs(t))
		if st.Approvers != (bundle.Version{}) {
			t.Fatalf("status approvers %+v", st.Approvers)
		}
		if _, err := client.CoreV1().ConfigMaps("cell-ops-system").Get(t.Context(), "approval-state", metav1.GetOptions{}); err == nil {
			t.Fatal("celld wrote an approval state without the flags")
		}
	})
	t.Run("failed state read ends the start", func(t *testing.T) {
		old := pinWait
		pinWait = time.Millisecond
		t.Cleanup(func() { pinWait = old })
		client := fake.NewClientset()
		client.PrependReactor("get", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
		d := testDeps(testTelemetry(discard()))
		d.kubeClient = func() (kubernetes.Interface, error) { return client, nil }
		var out bytes.Buffer
		if code := execute(t.Context(), append(validArgs(t), flags...), &out, d); code != 1 {
			t.Fatalf("exit code %d, want 1; output %s", code, out.String())
		}
		if !strings.Contains(out.String(), "take the approvers pin") {
			t.Fatalf("celld did not end on the pin: %s", out.String())
		}
		for _, a := range client.Actions() {
			if a.GetVerb() == "create" || a.GetVerb() == "update" {
				t.Fatalf("celld wrote the state: %v", a)
			}
		}
	})
	t.Run("state that does not decode keeps celld running", func(t *testing.T) {
		client := fake.NewClientset(&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: "cell-ops-system", Name: "approval-state"},
			Data:       map[string]string{"directory.json": "{bad"},
		})
		st, out := statusWith(t, client, append(validArgs(t), flags...))
		if st.Approvers != (bundle.Version{}) {
			t.Fatalf("status approvers %+v, want none", st.Approvers)
		}
		if !bytes.Contains([]byte(out), []byte("approvers_refused")) {
			t.Fatalf("no approvers_refused line: %s", out)
		}
	})
	t.Run("bad flags", func(t *testing.T) {
		for name, extra := range map[string][]string{
			"pin without a state":    {"--approvers-pin", pin},
			"state without a slash":  {"--approval-state-configmap", "approval-state"},
			"state with empty name":  {"--approval-state-configmap", "cell-ops-system/"},
			"state with empty space": {"--approval-state-configmap", "/approval-state"},
		} {
			t.Run(name, func(t *testing.T) {
				var out bytes.Buffer
				if code := execute(t.Context(), append(validArgs(t), extra...), &out, testDeps(testTelemetry(discard()))); code != 1 {
					t.Fatalf("exit code %d, want 1; output %s", code, out.String())
				}
			})
		}
	})
}
