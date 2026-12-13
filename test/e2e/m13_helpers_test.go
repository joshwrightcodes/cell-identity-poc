//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// m13Prefix starts the name of every namespace that an M13 test makes. gate:m13:repair deletes those namespaces.
	m13Prefix = "m13-"
	// m13CordonFile is the breadcrumb of gate:m13:repair with one cordoned node of dev-cp on each line.
	m13CordonFile = "m13-cordon"
	// m13ProbesFile is the breadcrumb of gate:m13:repair with one attestprobe run on each line: <cell> <run> <pod UID or ->.
	m13ProbesFile    = "m13-probes"
	m13ServerLabel   = "app.kubernetes.io/name=spire-server"
	m13ServerSet     = "spire-server"
	m13ProbeTimeout  = 10 * time.Second
	m13ProbeDeadline = 1800
	m13EvictWorkers  = 8
	// m13ExecTimeout bounds one exec into a SPIRE server pod, so a sample of the stop window cannot hang.
	m13ExecTimeout = "--request-timeout=30s"
)

// m13Namespace makes namespace m13-<random> in a cluster, with the label cell.poc.internal/e2e=true, Pod Security restricted and the
// NetworkPolicy default-deny alone. A test adds the egress that it needs.
func m13Namespace(t *testing.T, cluster string) string {
	t.Helper()
	ns := m13Prefix + randomHex(t, 4)
	t.Logf("made the namespace %s in %s with default deny", ns, cluster)
	createNamespaceWith(t, cluster, ns, "restricted", false)
	return ns
}

// m13ServerIn runs the spire-server binary in the server container of one SPIRE server pod of dev-cp, as the harness user.
func m13ServerIn(t *testing.T, pod string, args ...string) (string, error) {
	t.Helper()
	full := append([]string{m13ExecTimeout, "-n", spireNamespace, "exec", pod, "-c", "spire-server", "--", spireBinary}, args...)
	return kubectl(t, spireCluster, "", full...)
}

// m13ServerPod is the part of a SPIRE server pod that the M13 tests read.
type m13ServerPod struct {
	Name, UID, Node, Phase string
	Ready, Deleting        bool
}

// m13ServerPods returns the SPIRE server pods of dev-cp by name.
func m13ServerPods(t *testing.T) (map[string]m13ServerPod, error) {
	t.Helper()
	out, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "pods", "-l", m13ServerLabel, "-o", "json")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string  `json:"name"`
				UID               string  `json:"uid"`
				DeletionTimestamp *string `json:"deletionTimestamp"`
			} `json:"metadata"`
			Spec struct {
				NodeName string `json:"nodeName"`
			} `json:"spec"`
			Status struct {
				Phase      string `json:"phase"`
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return nil, fmt.Errorf("decode the SPIRE server pods of %s: %w", spireCluster, err)
	}
	pods := map[string]m13ServerPod{}
	for _, it := range list.Items {
		p := m13ServerPod{Name: it.Metadata.Name, UID: it.Metadata.UID, Node: it.Spec.NodeName, Phase: it.Status.Phase, Deleting: it.Metadata.DeletionTimestamp != nil}
		for _, c := range it.Status.Conditions {
			if c.Type == "Ready" && c.Status == "True" {
				p.Ready = !p.Deleting
			}
		}
		pods[p.Name] = p
	}
	return pods, nil
}

// m13ServerReplicas returns spec.replicas of the StatefulSet spire-server of dev-cp.
func m13ServerReplicas(t *testing.T) int {
	t.Helper()
	out, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "statefulset", m13ServerSet, "-o", "jsonpath={.spec.replicas}")
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		t.Fatalf("the StatefulSet %s of %s has the replicas %q: %v", m13ServerSet, spireCluster, out, err)
	}
	return n
}

// m13WaitServersReady waits until each named SPIRE server pod of dev-cp is Ready and does not terminate.
func m13WaitServersReady(t *testing.T, timeout time.Duration, names ...string) {
	t.Helper()
	waitFor(t, "the SPIRE servers "+strings.Join(names, " and ")+" of "+spireCluster+" Ready", timeout, func() (bool, string) {
		pods, err := m13ServerPods(t)
		if err != nil {
			return false, err.Error()
		}
		var notReady []string
		for _, n := range names {
			if p := pods[n]; !p.Ready {
				notReady = append(notReady, fmt.Sprintf("%s (phase %q, deleting %t)", n, p.Phase, p.Deleting))
			}
		}
		return len(notReady) == 0, "not Ready: " + strings.Join(notReady, ", ")
	})
}

// m13ReadyServer returns one Ready SPIRE server pod of dev-cp, the first by name. The servers share the datastore, so any Ready pod answers a
// read or an evict of agents.
func m13ReadyServer(t *testing.T) (string, error) {
	t.Helper()
	pods, err := m13ServerPods(t)
	if err != nil {
		return "", err
	}
	var ready []string
	for name, p := range pods {
		if p.Ready {
			ready = append(ready, name)
		}
	}
	if len(ready) == 0 {
		return "", fmt.Errorf("no SPIRE server pod of %s is Ready", spireCluster)
	}
	slices.Sort(ready)
	return ready[0], nil
}

// m13ServerSKIs returns, for each Ready SPIRE server pod of dev-cp by name, the subject key ID of the intermediate CA that its active X.509
// authority chains to (.active.upstream_authority_subject_key_id of spire-server localauthority x509 show, as scripts/pki-rotate-intermediate.sh
// and scripts/verify-lib.sh read it). attestprobe --repeat prints the same ID for each SVID that the server issues.
func m13ServerSKIs(t *testing.T) map[string]string {
	t.Helper()
	pods, err := m13ServerPods(t)
	if err != nil {
		t.Fatal(err)
	}
	skis := map[string]string{}
	for name, p := range pods {
		if !p.Ready {
			continue
		}
		out, err := m13ServerIn(t, name, "localauthority", "x509", "show", "-socketPath", spireSocket, "-output", "json")
		if err != nil {
			t.Fatalf("spire-server localauthority x509 show in %s: %v", name, err)
		}
		ski, err := m13AuthoritySKI(out)
		if err != nil {
			t.Fatalf("the local authority of %s: %v", name, err)
		}
		skis[name] = ski
	}
	return skis
}

// m13AgentClusters returns the clusters whose agents attest to the SPIRE server of dev-cp: each cell and dev-cp.
func m13AgentClusters(t *testing.T) []string {
	t.Helper()
	return append(clustersWith(t, agentCellSet), spireCluster)
}

// m13ListAgentPods returns the pods with a spire-agent container in the clusters, with the restart count of each container.
func m13ListAgentPods(t *testing.T, clusters []string) []m9Pod {
	t.Helper()
	var out []m9Pod
	for _, c := range clusters {
		pods, err := m9ListPods(t, c)
		if err != nil {
			t.Fatalf("list the pods of %s: %v", c, err)
		}
		out = append(out, m13AgentPods(pods)...)
	}
	if len(out) == 0 {
		t.Fatalf("no pod in %v runs a spire-agent container", clusters)
	}
	return out
}

// m13AgentExpiries reads spire-server agent list through one SPIRE server pod of dev-cp, and returns the latest SVID expiry of the agent of
// each pod, by pod key. A banned agent and the agent of a pod that is not in pods do not count.
func m13AgentExpiries(t *testing.T, server string, pods []m9Pod) (map[string]time.Time, error) {
	t.Helper()
	out, err := m13ServerIn(t, server, "agent", "list", "-socketPath", spireSocket, "-output", "json")
	if err != nil {
		return nil, err
	}
	agents, err := parseM9Agents(out)
	if err != nil {
		return nil, err
	}
	got := map[string]time.Time{}
	for key, a := range m9AgentsByPod(agents, pods) {
		got[key] = a.Expires
	}
	return got, nil
}

// m13WaitAgentsLive waits until the agent of each pod has an SVID that has not expired, read through one SPIRE server pod.
func m13WaitAgentsLive(t *testing.T, server string, pods []m9Pod, timeout time.Duration) {
	t.Helper()
	waitFor(t, fmt.Sprintf("a live agent SVID for each of %d pods with a spire-agent container", len(pods)), timeout, func() (bool, string) {
		exp, err := m13AgentExpiries(t, server, pods)
		if err != nil {
			return false, err.Error()
		}
		now := time.Now()
		var down []string
		for _, p := range pods {
			if e, ok := exp[p.Key()]; !ok || !e.After(now) {
				down = append(down, fmt.Sprintf("%s (expiry %s)", p.Key(), e.Format(time.RFC3339)))
			}
		}
		return len(down) == 0, "no live SVID: " + strings.Join(down, ", ")
	})
}

// m13AgentTTL returns agent_ttl of the live config of the SPIRE server of dev-cp.
func m13AgentTTL(t *testing.T) time.Duration {
	t.Helper()
	conf, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "configmap", "spire-server", "-o", `jsonpath={.data.server\.conf}`)
	if err != nil {
		t.Fatal(err)
	}
	ttl, err := time.ParseDuration(agentTTL(conf))
	if err != nil || ttl <= 0 {
		t.Fatalf("the SPIRE server config of %s sets agent_ttl %q: %v", spireCluster, agentTTL(conf), err)
	}
	return ttl
}

// m13Cordon cordons a node of dev-cp. It writes the node to build/gate/m13-cordon first, so gate:m13:repair uncordons it after a run that
// stopped early. The returned function uncordons the node and then removes the line. t.Cleanup calls it too, so the node is uncordoned also
// when the test fails. A failed uncordon keeps the line for the repair.
func m13Cordon(t *testing.T, node string) (release func()) {
	t.Helper()
	added := m10Mark(t, m13CordonFile, node)
	done := false
	release = func() {
		if done {
			return
		}
		if _, err := kubectl(t, spireCluster, "", "uncordon", node); err != nil {
			t.Errorf("uncordon the node %s of %s: %v. Run: mise run gate:m13:repair", node, spireCluster, err)
			return
		}
		done = true
		t.Logf("uncordoned the node %s of %s", node, spireCluster)
		if added {
			m10Unmark(t, m13CordonFile, node)
		}
	}
	t.Cleanup(release)
	if _, err := kubectl(t, spireCluster, "", "cordon", node); err != nil {
		t.Fatalf("cordon the node %s of %s: %v", node, spireCluster, err)
	}
	t.Logf("cordoned the node %s of %s", node, spireCluster)
	return release
}

// m13ProbeRun is a running attestprobe --repeat pod. line is its current line of build/gate/m13-probes.
type m13ProbeRun struct {
	cell, run, pod, uid, line string
	every                     time.Duration
}

// m13Probe starts attestprobe --repeat n --every every in a cell through the M2 probe Job: as celld in cell-identity-system, with the egress
// of celld, against the node port of the SPIRE server of dev-cp. It waits until the pod runs. Each attempt has the limit m13ProbeTimeout.
// The run goes to build/gate/m13-probes before the Job, and its line gets the pod UID as soon as the pod exists, so gate:m13:repair finds the
// objects and the agents of the run after a run that stopped early. When the test ends, the Job goes first, then every agent that the probe
// pod attested is evicted, then the line.
func m13Probe(t *testing.T, cell string, n int, every time.Duration) *m13ProbeRun {
	t.Helper()
	p := &m13ProbeRun{cell: cell, run: randomHex(t, 4), every: every}
	p.line = cell + " " + p.run + " -"
	m10Mark(t, m13ProbesFile, p.line)
	t.Cleanup(func() { p.cleanup(t) })
	job := startAttestProbe(t, probe{cell: cell, namespace: celldNamespace, account: celldAccount, variant: "good",
		extra:    []string{"--repeat", strconv.Itoa(n), "--every", every.String(), "--timeout", m13ProbeTimeout.String()},
		deadline: m13ProbeDeadline, run: p.run})
	waitFor(t, "the pod of Job "+job.name+" in "+cell+" running", podTimeout, func() (bool, string) {
		out, err := kubectl(t, cell, "", "-n", celldNamespace, "get", "pods", "-l", probeLabel+"="+job.run,
			"-o", `jsonpath={range .items[*]}{.metadata.name} {.metadata.uid} {.status.phase}{"\n"}{end}`)
		if err != nil {
			return false, err.Error()
		}
		fields := strings.Fields(out)
		if len(fields) != 3 {
			return false, fmt.Sprintf("pods %q", out)
		}
		p.pod = fields[0]
		if p.uid == "" {
			line := cell + " " + p.run + " " + fields[1]
			m10Mark(t, m13ProbesFile, line)
			m10Unmark(t, m13ProbesFile, p.line)
			p.uid, p.line = fields[1], line
		}
		switch fields[2] {
		case "Running":
			return true, ""
		case "Succeeded", "Failed":
			logs, _ := kubectl(t, cell, "", "-n", celldNamespace, "logs", p.pod)
			t.Fatalf("the probe pod %s ended %s before the test read it: %s", p.pod, fields[2], lastLines(logs, 5))
		}
		return false, "phase " + fields[2]
	})
	t.Logf("attestprobe --repeat %d --every %s runs in %s/%s as %s", n, every, cell, celldNamespace, p.pod)
	return p
}

// attempts reads the attempts that the probe pod logged so far.
func (p *m13ProbeRun) attempts(t *testing.T) ([]m13Attempt, error) {
	t.Helper()
	logs, err := kubectl(t, p.cell, "", "-n", celldNamespace, "logs", p.pod, "-c", "attestprobe", "--timestamps")
	if err != nil {
		return nil, err
	}
	return parseM13ProbeLog(logs, p.every)
}

// cleanup runs after the cleanup of the Job. It evicts the agents of the probe pod, and removes the line of build/gate/m13-probes only when no
// object of the run is left and every evict worked. Otherwise the line stays for gate:m13:repair.
func (p *m13ProbeRun) cleanup(t *testing.T) {
	t.Helper()
	left, err := kubectl(t, p.cell, "", "-n", celldNamespace, "get", "jobs,networkpolicies", "-l", probeLabel+"="+p.run, "-o", "name")
	if err != nil || strings.TrimSpace(left) != "" {
		t.Errorf("the attestprobe objects of the run %s in %s are still there (%v): %s. Run: mise run gate:m13:repair", p.run, p.cell, err, strings.TrimSpace(left))
		return
	}
	if p.uid != "" && !m13EvictProbeAgents(t, p.cell, p.uid) {
		return
	}
	m10Unmark(t, m13ProbesFile, p.line)
}

// m13EvictProbeAgents evicts each agent that a probe pod attested, through a Ready SPIRE server pod. Its agent IDs carry the pod UID. It
// reports whether every evict worked.
func m13EvictProbeAgents(t *testing.T, cell, uid string) bool {
	t.Helper()
	server, err := m13ReadyServer(t)
	if err != nil {
		t.Errorf("evict the agents of the probe pod %s: %v. Run: mise run gate:m13:repair", uid, err)
		return false
	}
	out, err := m13ServerIn(t, server, "agent", "list", "-socketPath", spireSocket, "-output", "json")
	if err != nil {
		t.Errorf("list the agents to evict those of the probe pod %s: %v. Run: mise run gate:m13:repair", uid, err)
		return false
	}
	agents, err := parseM9Agents(out)
	if err != nil {
		t.Errorf("list the agents to evict those of the probe pod %s: %v. Run: mise run gate:m13:repair", uid, err)
		return false
	}
	var ids []string
	for _, a := range agents {
		if a.Cluster == cell && a.UID == uid && strings.HasPrefix(a.Path, "/spire/agent/cluster_jwt/") {
			ids = append(ids, "spiffe://"+spireTD+a.Path)
		}
	}
	work := make(chan string)
	var mu sync.Mutex
	var failed []string
	var wg sync.WaitGroup
	for range min(m13EvictWorkers, len(ids)) {
		wg.Go(func() {
			for id := range work {
				if out, err := m13ServerIn(t, server, "agent", "evict", "-socketPath", spireSocket, "-spiffeID", id); err != nil {
					mu.Lock()
					failed = append(failed, fmt.Sprintf("%s: %v: %s", id, err, strings.TrimSpace(out)))
					mu.Unlock()
				}
			}
		})
	}
	for _, id := range ids {
		work <- id
	}
	close(work)
	wg.Wait()
	if len(failed) > 0 {
		t.Errorf("evict %d of %d agents of the probe pod %s failed: %s. Run: mise run gate:m13:repair", len(failed), len(ids), uid, strings.Join(m13First(failed, 5), "; "))
		return false
	}
	t.Logf("evicted the %d agents that the probe pod %s attested", len(ids), uid)
	return true
}
