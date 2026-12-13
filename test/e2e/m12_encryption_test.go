//go:build e2e

package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	// m12KmsdBound bounds one call of mise run that stops or starts kmsd. A start reads each KEK from the secret manager.
	m12KmsdBound = 5 * time.Minute
	// The client certificate of the health check of kubeadm, which etcdctl uses in the etcd pod of a kind node.
	m12EtcdCA   = "/etc/kubernetes/pki/etcd/ca.crt"
	m12EtcdCert = "/etc/kubernetes/pki/etcd/healthcheck-client.crt"
	m12EtcdKey  = "/etc/kubernetes/pki/etcd/healthcheck-client.key"
)

// m12Etcd returns the raw value of an etcd key of a cluster, read with etcdctl in the etcd pod. The value is binary. A caller checks its prefix
// and its bytes, and never prints it.
func m12Etcd(t *testing.T, cluster, key string) []byte {
	t.Helper()
	out, err := kubectl(t, cluster, "", "-n", "kube-system", "exec", "etcd-"+cluster+"-control-plane", "--", "etcdctl",
		"--endpoints=https://127.0.0.1:2379", "--cacert="+m12EtcdCA, "--cert="+m12EtcdCert, "--key="+m12EtcdKey,
		"get", key, "--print-value-only")
	if err != nil {
		t.Fatalf("read the etcd key %s of %s: %v", key, cluster, err)
	}
	if out == "" {
		t.Fatalf("etcd of %s holds no value under %s", cluster, key)
	}
	return []byte(out)
}

// m12PutSecret writes a Secret of one key v with the value, through stdin so that no argument and no error holds it. With replace it
// writes over an existing Secret, which makes the API server encrypt it again.
func m12PutSecret(t *testing.T, cluster, ns, name, value string, replace bool) error {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]any{"name": name, "namespace": ns, "labels": map[string]any{testNamespaceLabel: "true"}},
		"type":     "Opaque",
		"data":     map[string]any{"v": base64.StdEncoding.EncodeToString([]byte(value))},
	})
	if err != nil {
		t.Fatal(err)
	}
	verb := "create"
	if replace {
		verb = "replace"
	}
	_, err = kubectl(t, cluster, string(body), verb, "-f", "-")
	return err
}

// m12GetSecret reads a Secret, which makes the API server decrypt it, and returns the base64 value of its key v.
func m12GetSecret(t *testing.T, cluster, ns, name string) (string, error) {
	t.Helper()
	return kubectl(t, cluster, "", "-n", ns, "get", "secret", name, "-o", "jsonpath={.data.v}")
}

// m12KmsdStatus returns the answer of mise run kms:serve -- status.
func m12KmsdStatus(t *testing.T) m12Kmsd {
	t.Helper()
	out, err := m8Command(t, m12KmsdBound, "", "run", "kms:serve", "--", "status")
	if err != nil {
		t.Fatalf("mise run kms:serve -- status: %v", err)
	}
	st, err := m12ParseKmsd(out)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// m12KmsdAnswers reports whether kmsd runs and answers, without stopping the test.
func m12KmsdAnswers(t *testing.T) bool {
	t.Helper()
	out, err := m8Command(t, m12KmsdBound, "", "run", "kms:serve", "--", "status")
	if err != nil {
		return false
	}
	st, err := m12ParseKmsd(out)
	return err == nil && st.answers()
}

// m12PodState returns the restart state of every pod of a cluster.
func m12PodState(t *testing.T, cluster string) map[string]m12Pod {
	t.Helper()
	out, err := kubectl(t, cluster, "", "get", "pods", "-A", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	pods, err := m12ParsePods([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	return pods
}

// m12WaitReady waits until the API server of a cluster answers /readyz with ok.
func m12WaitReady(t *testing.T, cluster string, d time.Duration) bool {
	t.Helper()
	end := time.Now().Add(d)
	for {
		if out, err := kubectl(t, cluster, "", "get", "--raw", "/readyz"); err == nil && strings.TrimSpace(out) == "ok" {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(3 * time.Second)
	}
}

// m12Short cuts an error text, so that a log line stays one line.
func m12Short(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 400 {
		s = s[:400] + "..."
	}
	return s
}

// TestM12SecretsEncrypted, in dev-cp (gate check 4): the etcd value of spire-upstream starts with the provider prefix, and the value of a canary
// Secret that holds neither its plain nor its base64 form. kms:encrypt -- status shows zero plain Secrets in each cluster with admission. No file of the node of dev-cp
// holds a key line, and the directory of the plugin config holds only plugin.json. The test catches an API server that stores Secrets under identity,
// and a plugin that leaves a KEK or a TLS key on the node.
func TestM12SecretsEncrypted(t *testing.T) {
	const cluster = cpClusterName
	ns := m12Namespace(t, cluster)
	plain := randomHex(t, 16)
	if err := m12PutSecret(t, cluster, ns, "m12-canary", plain, false); err != nil {
		t.Fatalf("make the canary Secret: %v", err)
	}

	t.Run("ciphertext", func(t *testing.T) {
		own := m12Etcd(t, cluster, "/registry/secrets/spire-system/spire-upstream")
		for _, p := range m12CheckEtcdValue(own, nil) {
			t.Errorf("the etcd value of spire-upstream: %s", p)
		}
		canary := m12Etcd(t, cluster, "/registry/secrets/"+ns+"/m12-canary")
		for _, p := range m12CheckEtcdValue(canary, []byte(plain)) {
			t.Errorf("the etcd value of the canary Secret: %s", p)
		}
		t.Logf("verify row 7: etcdctl in the etcd pod of %s read the values of spire-upstream and of the canary Secret, and both are checked against the prefix %s", cluster, m12EncPrefix)
	})

	t.Run("all_encrypted", func(t *testing.T) {
		for _, c := range clustersWith(t, "admission") {
			out, err := m8Command(t, m12KmsdBound, "", "run", "kms:encrypt", "--", "status", "--cluster", c)
			if err != nil {
				t.Errorf("kms:encrypt -- status of %s: %v", c, err)
				continue
			}
			st, err := m12ParseEnc(out)
			if err != nil {
				t.Errorf("%s: %v", c, err)
				continue
			}
			total := 0
			for _, n := range st.ByKeyID {
				total += n
			}
			t.Logf("%s: key_id %s, %d plain Secrets, %d Secrets under a key_id, plugin answers %v", c, st.KeyID, st.Plain, total, st.Plugin)
			if st.Plain != 0 || !st.Plugin || st.KeyID == "" || total == 0 {
				t.Errorf("%s holds %d plain Secrets, with plugin %v, key_id %q and %d Secrets under a key_id, want 0 plain, a plugin and a key_id", c, st.Plain, st.Plugin, st.KeyID, total)
			}
		}
	})

	t.Run("no_kek_on_node", func(t *testing.T) {
		node := cluster + "-control-plane"
		out, err := dockerExec(t, node, "", "sh", "-c",
			"grep -rl -e 'KMS-KEK:' -e 'KMS-TLS:' /etc/kubernetes /var/lib/kubelet /var/run/kmsplugin; echo rc=$?")
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		rc := lines[len(lines)-1]
		if files := lines[:len(lines)-1]; len(files) != 0 || rc != "rc=1" {
			t.Errorf("the search of %s for a key line gave %d files and %s, want none and rc=1", node, len(files), rc)
		}
		listing, err := dockerExec(t, node, "", "ls", "-A", "/etc/kubernetes/kms")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Fields(listing); !slices.Equal(got, []string{"plugin.json"}) {
			t.Errorf("/etc/kubernetes/kms on %s holds %v, want only plugin.json", node, got)
		}
	})
}

// m12Outage is what the outage test records about the writes.
type m12Outage struct {
	stopped      time.Time
	refusedAfter time.Duration
	refusedErr   string
	writes       int
}

// TestM12KmsdOutage, in dev-cell-2: kmsd stops for every cluster. Secret reads continue for 5 minutes, and the test records when the first write is refused,
// and with what error (verify row 12). An API server that restarts while kmsd is down keeps /livez at ok and cannot read a Secret (verify row 13).
// After the start of kmsd, a read and a write succeed within a minute. No pod outside kube-system restarts. The test writes the line
// "stopped <UTC>" to build/gate/m12-kmsd before the stop, and a cleanup starts kmsd on every path and removes the file only after kmsd answers.
func TestM12KmsdOutage(t *testing.T) {
	const cluster = "dev-cell-2"
	node := cluster + "-control-plane"
	item := os.Getenv("POC_KMS_ITEM")
	if item == "" {
		t.Log("POC_KMS_ITEM is not in the environment of the test, so the output of kms:serve is not scrubbed")
	}
	if _, err := os.Stat(m10GateFile("m12-kmsd")); err == nil {
		t.Fatal("build/gate/m12-kmsd exists, so an earlier run left kmsd stopped. Run: mise run gate:m12:repair")
	}
	if !m12KmsdAnswers(t) {
		t.Fatal("kmsd does not answer. Run: mise run kms:serve -- start")
	}
	ns := m12Namespace(t, cluster)
	const seed = "m12-seed"
	if err := m12PutSecret(t, cluster, ns, seed, randomHex(t, 16), false); err != nil {
		t.Fatalf("make the seed Secret: %v", err)
	}
	if _, err := m12GetSecret(t, cluster, ns, seed); err != nil {
		t.Fatalf("read the seed Secret before the stop: %v", err)
	}
	before := m12PodState(t, cluster)

	out := &m12Outage{}
	t.Cleanup(func() {
		if !m12KmsdAnswers(t) {
			if o, err := m8Command(t, m12KmsdBound, "", "run", "kms:serve", "--", "start"); err != nil {
				t.Errorf("start kmsd: %v\n%s", m12Scrub(err.Error(), item), m12Scrub(o, item))
			}
		}
		end := time.Now().Add(2 * time.Minute)
		for !m12KmsdAnswers(t) && time.Now().Before(end) {
			time.Sleep(3 * time.Second)
		}
		if !m12KmsdAnswers(t) {
			t.Errorf("kmsd does not answer after the cleanup. Run: mise run gate:m12:repair")
			return
		}
		if err := os.Remove(m10GateFile("m12-kmsd")); err != nil && !os.IsNotExist(err) {
			t.Errorf("remove build/gate/m12-kmsd: %v", err)
		}
		if !m12WaitReady(t, cluster, 5*time.Minute) {
			t.Errorf("the API server of %s is not ready 5 minutes after kmsd started again", cluster)
		}
	})

	m10Mark(t, "m12-kmsd", m12KmsdLine(time.Now()))
	if o, err := m8Command(t, m12KmsdBound, "", "run", "kms:serve", "--", "stop"); err != nil {
		t.Fatalf("stop kmsd: %v\n%s", m12Scrub(err.Error(), item), m12Scrub(o, item))
	}
	out.stopped = time.Now()
	if m12KmsdAnswers(t) {
		t.Fatal("kmsd still answers after kms:serve -- stop")
	}

	write := func(t *testing.T) {
		out.writes++
		err := m12PutSecret(t, cluster, ns, fmt.Sprintf("m12-w-%d", out.writes), randomHex(t, 8), false)
		switch {
		case err == nil:
		case m12KmsWriteErr(err.Error()):
			if out.refusedErr == "" {
				out.refusedAfter, out.refusedErr = time.Since(out.stopped), m12Short(err)
			}
		default:
			t.Errorf("a Secret write of %s failed %s after the stop with an error that is not a KMS error: %s", cluster, time.Since(out.stopped).Round(time.Second), m12Short(err))
		}
	}

	t.Run("reads_continue", func(t *testing.T) {
		end := out.stopped.Add(5 * time.Minute)
		for reads := 0; time.Now().Before(end); reads++ {
			if _, err := m12GetSecret(t, cluster, ns, seed); err != nil {
				t.Errorf("a Secret read of %s failed %s after the stop, after %d reads: %s", cluster, time.Since(out.stopped).Round(time.Second), reads, m12Short(err))
				return
			}
			if out.refusedErr == "" {
				write(t)
			}
			time.Sleep(10 * time.Second)
		}
	})

	t.Run("writes_after_coast", func(t *testing.T) {
		end := out.stopped.Add(10 * time.Minute)
		for out.refusedErr == "" && time.Now().Before(end) && !t.Failed() {
			write(t)
			if out.refusedErr == "" {
				time.Sleep(10 * time.Second)
			}
		}
		if out.refusedErr == "" {
			t.Logf("verify row 12: no Secret write of %s was refused within %s of the stop, after %d writes", cluster, time.Since(out.stopped).Round(time.Second), out.writes)
			return
		}
		t.Logf("verify row 12: the first refused Secret write of %s came %s after the stop, with the error: %s", cluster, out.refusedAfter.Round(time.Second), out.refusedErr)
	})

	t.Run("restart_while_down", func(t *testing.T) {
		id, err := dockerExec(t, node, "", "sh", "-c", "crictl ps --name '^kube-apiserver$' --state running -q | head -n1")
		id = strings.TrimSpace(id)
		if err != nil || id == "" {
			t.Fatalf("find the kube-apiserver container of %s: %q, %v", node, id, err)
		}
		if _, err := dockerExec(t, node, "", "crictl", "stop", id); err != nil {
			t.Fatalf("stop the kube-apiserver container of %s: %v", node, err)
		}
		livez := func() bool {
			got, err := kubectl(t, cluster, "", "get", "--raw", "/livez")
			return err == nil && strings.TrimSpace(got) == "ok"
		}
		waitFor(t, "/livez of "+cluster+" to answer ok after the restart", 4*time.Minute, func() (bool, string) { return livez(), "no ok" })
		if now, err := dockerExec(t, node, "", "sh", "-c", "crictl ps --name '^kube-apiserver$' --state running -q | head -n1"); err != nil || strings.TrimSpace(now) == "" || strings.TrimSpace(now) == id {
			t.Errorf("the kube-apiserver container of %s is %q after the stop of %q (%v), want a new one", node, strings.TrimSpace(now), id, err)
		}
		started := time.Now()
		failed := false
		for i := 0; i < 4 && !failed; i++ {
			if !livez() {
				t.Errorf("/livez of %s does not answer ok %s after it first did", cluster, time.Since(started).Round(time.Second))
			}
			_, err := m12GetSecret(t, cluster, ns, seed)
			switch {
			case err == nil:
				time.Sleep(5 * time.Second)
			case m12KmsReadErr(err.Error()):
				failed = true
				t.Logf("verify row 13: a Secret read of %s failed with kmsd down, %s after /livez answered: %s", cluster, time.Since(started).Round(time.Second), m12Short(err))
			default:
				t.Errorf("a Secret read of %s failed with an error that is not a KMS error: %s", cluster, m12Short(err))
				failed = true
			}
		}
		if !failed {
			t.Errorf("a Secret read of %s succeeded after the restart of its API server with kmsd down", cluster)
		}
		time.Sleep(15 * time.Second)
		if !livez() {
			t.Errorf("/livez of %s does not answer ok 15 seconds later", cluster)
		}
		t.Logf("verify row 13: /livez of %s was polled while kmsd was down", cluster)
	})

	t.Run("recovers", func(t *testing.T) {
		if o, err := m8Command(t, m12KmsdBound, "", "run", "kms:serve", "--", "start"); err != nil {
			t.Fatalf("start kmsd: %v\n%s", m12Scrub(err.Error(), item), m12Scrub(o, item))
		}
		if !m12KmsdAnswers(t) {
			t.Fatal("kmsd does not answer after kms:serve -- start")
		}
		began := time.Now()
		var readAt, writeAt time.Duration
		for time.Since(began) < time.Minute {
			if readAt == 0 {
				if _, err := m12GetSecret(t, cluster, ns, seed); err == nil {
					readAt = time.Since(began)
				}
			}
			if readAt != 0 && writeAt == 0 {
				if err := m12PutSecret(t, cluster, ns, "m12-after", randomHex(t, 8), false); err == nil {
					writeAt = time.Since(began)
				}
			}
			if writeAt != 0 {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if readAt == 0 || writeAt == 0 {
			t.Fatalf("within a minute of the start of kmsd, a Secret read succeeded after %s and a write after %s (0 means never)", readAt, writeAt)
		}
		t.Logf("verify row 13: a Secret read of %s succeeded %s after kmsd started, and a write %s after", cluster, readAt.Round(time.Second), writeAt.Round(time.Second))
	})

	t.Run("no_restarts_elsewhere", func(t *testing.T) {
		after := m12PodState(t, cluster)
		for _, p := range m12RestartDiff(before, after, func(k string) bool { return m12OutsideKubeSystem(k) || m12ProbeNamespace(k) }) {
			t.Errorf("in %s, %s during the outage", cluster, p)
		}
	})
}

// TestM12KekRotation, in dev-cell-2, only with GATE_M12_ROTATE=1 because each rotation writes a new item in the secret store: mise run kms:rotate-kek
// makes a KEK, promotes it, writes a canary under it, rewrites each Secret and retires the old KEK. A canary Secret is under the new key_id (verify row 16),
// no Secret is under the old one, every Secret reads again, and no pod restarts. The test catches a rotation that retires a key while a Secret still
// needs it.
func TestM12KekRotation(t *testing.T) {
	if os.Getenv("GATE_M12_ROTATE") != "1" {
		t.Skip("TestM12KekRotation runs only with GATE_M12_ROTATE=1, because each rotation writes a new secret manager item")
	}
	const cluster = "dev-cell-2"
	item := os.Getenv("POC_KMS_ITEM")
	if item == "" {
		t.Log("POC_KMS_ITEM is not in the environment of the test, so the output of kms:rotate-kek is not scrubbed")
	}
	st := m12KmsdStatus(t)
	if !st.answers() {
		t.Fatal("kmsd does not answer. Run: mise run kms:serve -- start")
	}
	k := st.Kmsd.Clusters[cluster]
	if k.State != "active" || k.KeyID == "" || len(k.Retiring) != 0 {
		t.Fatalf("kmsd holds %+v for %s, want an active KEK and no retiring KEK. Run: mise run gate:m12:repair", k, cluster)
	}
	oldKey, oldRetired := k.KeyID, k.Retired
	ns := m12Namespace(t, cluster)
	seedPlain := randomHex(t, 16)
	seed := base64.StdEncoding.EncodeToString([]byte(seedPlain))
	if err := m12PutSecret(t, cluster, ns, "m12-seed", seedPlain, false); err != nil {
		t.Fatalf("make the seed Secret: %v", err)
	}
	before := m12PodState(t, cluster)

	var canaryNanos atomic.Int64
	started := time.Now()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if b, err := os.ReadFile(m10GateFile("m12-rotation")); err == nil && canaryNanos.Load() == 0 {
				for _, l := range strings.Split(string(b), "\n") {
					if strings.HasPrefix(l, cluster+" canary "+oldKey+" ") {
						canaryNanos.Store(int64(time.Since(started)))
					}
				}
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
			}
		}
	}()
	res, err := miseRun(t, 35*time.Minute, []string{"GATE_M12_ROTATE=1"}, "kms:rotate-kek", "--", "--cluster", cluster)
	close(stop)
	<-done
	took := time.Since(started)
	if err != nil {
		lines := strings.Split(strings.TrimSpace(res), "\n")
		t.Fatalf("kms:rotate-kek of %s failed after %s: %v\n%s", cluster, took.Round(time.Second), m12Scrub(err.Error(), item),
			m12Scrub(strings.Join(lines[max(0, len(lines)-5):], "\n"), item))
	}
	var rot struct {
		Cluster string   `json:"cluster"`
		OldKeys []string `json:"old_key_ids"`
		NewKey  string   `json:"new_key_id"`
		Retired bool     `json:"retired"`
		Resumed bool     `json:"resumed"`
	}
	if err := json.Unmarshal([]byte(m12LastLine(res)), &rot); err != nil {
		t.Fatalf("kms:rotate-kek printed no result line: %v", err)
	}
	if rot.Cluster != cluster || !rot.Retired || rot.Resumed || !slices.Equal(rot.OldKeys, []string{oldKey}) || rot.NewKey == "" || rot.NewKey == oldKey {
		t.Fatalf("kms:rotate-kek printed old %v and new %q, retired %v, resumed %v, want old [%s] and a new key", rot.OldKeys, rot.NewKey, rot.Retired, rot.Resumed, oldKey)
	}
	newKey := rot.NewKey
	canaryAt := time.Duration(canaryNanos.Load())
	t.Logf("verify row 16: the rotation of %s from %s to %s took %s, and the canary line came %s after the start", cluster, oldKey, newKey, took.Round(time.Second), canaryAt.Round(time.Second))

	t.Run("new_key_active", func(t *testing.T) {
		after := m12KmsdStatus(t)
		if c := after.Kmsd.Clusters[cluster]; c.State != "active" || c.KeyID != newKey {
			t.Errorf("kmsd holds %+v for %s, want the active key_id %s", c, cluster, newKey)
		}
		out, err := m8Command(t, m12KmsdBound, "", "run", "kms:encrypt", "--", "status", "--cluster", cluster)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := m12ParseEnc(out)
		if err != nil {
			t.Fatal(err)
		}
		if enc.KeyID != newKey || !enc.Plugin || enc.Plain != 0 {
			t.Errorf("the plugin of %s reports key_id %s, plugin %v and %d plain Secrets, want %s, true and 0", cluster, enc.KeyID, enc.Plugin, enc.Plain, newKey)
		}
		key := "/registry/secrets/" + ns + "/m12-canary"
		if err := m12PutSecret(t, cluster, ns, "m12-canary", randomHex(t, 16), false); err != nil {
			t.Fatalf("make the canary Secret: %v", err)
		}
		waitFor(t, "the canary Secret of "+cluster+" under the key_id "+newKey, 4*time.Minute, func() (bool, string) {
			v := m12Etcd(t, cluster, key)
			if m12UnderKey(v, newKey) && !bytes.Contains(v, []byte(oldKey)) {
				return true, ""
			}
			if err := m12PutSecret(t, cluster, ns, "m12-canary", randomHex(t, 16), true); err != nil {
				return false, m12Short(err)
			}
			return false, "the value is not under " + newKey
		})
	})

	t.Run("old_key_retired", func(t *testing.T) {
		out, err := m8Command(t, m12KmsdBound, "", "run", "kms:encrypt", "--", "count", "--cluster", cluster, "--key-id", oldKey)
		if err != nil {
			t.Fatal(err)
		}
		if got := m12LastLine(out); got != "0" {
			t.Errorf("etcd of %s holds %s Secrets under %s, want 0", cluster, got, oldKey)
		}
		c := m12KmsdStatus(t).Kmsd.Clusters[cluster]
		t.Logf("kmsd offers no unwrap verb, so the retired KEK %s is judged by the count under it (0) and by the kmsd state: retired %d (was %d), not active, not retiring", oldKey, c.Retired, oldRetired)
		if c.KeyID == oldKey || slices.Contains(c.Retiring, oldKey) || c.Retired <= oldRetired {
			t.Errorf("kmsd holds %+v for %s, want %s neither active nor retiring and the retired count above %d", c, cluster, oldKey, oldRetired)
		}
	})

	t.Run("secrets_readable", func(t *testing.T) {
		if _, err := kubectl(t, cluster, "", "get", "secrets", "-A", "-o", "name"); err != nil {
			t.Fatalf("list every Secret of %s: %v", cluster, err)
		}
		got, err := m12GetSecret(t, cluster, ns, "m12-seed")
		if err != nil {
			t.Fatalf("read the seed Secret of %s: %v", cluster, err)
		}
		if got != seed {
			t.Errorf("the seed Secret of %s reads back another value", cluster)
		}
	})

	t.Run("no_pod_restarts", func(t *testing.T) {
		for _, p := range m12RestartDiff(before, m12PodState(t, cluster), m12ProbeNamespace) {
			t.Errorf("in %s, %s during the rotation", cluster, p)
		}
	})

	t.Cleanup(func() {
		if t.Failed() {
			return
		}
		path := m10GateFile("m12-rotation")
		b, err := os.ReadFile(path)
		if err != nil {
			return
		}
		if rest := m12DropCluster(string(b), cluster); rest == "" {
			_ = os.Remove(path)
		} else if err := os.WriteFile(path, []byte(rest), 0o644); err != nil {
			t.Errorf("write build/gate/m12-rotation: %v", err)
		}
	})
}
