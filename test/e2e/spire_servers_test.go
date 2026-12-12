//go:build e2e

package e2e

import (
	"testing"
	"time"
)

// spireServerPods returns the SPIRE server pods of dev-cp that the StatefulSet spire-server declares, spire-server-0 first. A per-server fact
// (the active authority, the plugin and agent-ban logs, a restart) is read from each of them.
func spireServerPods(t *testing.T) ([]string, error) {
	t.Helper()
	out, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "statefulset", m13ServerSet, "-o", "jsonpath={.spec.replicas}")
	if err != nil {
		return nil, err
	}
	return spireServerNames(out)
}

// mustSpireServerPods is spireServerPods, and fails the test on an error.
func mustSpireServerPods(t *testing.T) []string {
	t.Helper()
	pods, err := spireServerPods(t)
	if err != nil {
		t.Fatal(err)
	}
	return pods
}

// spireSinceTime is the kubectl logs argument for the lines since a time.
func spireSinceTime(since time.Time) string {
	return "--since-time=" + since.UTC().Format(time.RFC3339)
}

// spireServerLogs reads one container log of each SPIRE server pod of dev-cp, by pod. The args go to kubectl logs. A read error of any pod
// is returned, so a per-server check never judges a pod that it could not read.
func spireServerLogs(t *testing.T, container string, args ...string) (map[string]string, error) {
	t.Helper()
	pods, err := spireServerPods(t)
	if err != nil {
		return nil, err
	}
	logs := map[string]string{}
	for _, pod := range pods {
		out, err := kubectl(t, spireCluster, "", append([]string{"-n", spireNamespace, "logs", pod, "-c", container}, args...)...)
		if err != nil {
			return nil, err
		}
		logs[pod] = out
	}
	return logs, nil
}

// spireServerLog returns the joined log of one container of every SPIRE server pod of dev-cp since a time. It does not fail the test, as
// m9PodLog: a read error is logged, and the log of that pod is left out.
func spireServerLog(t *testing.T, container string, since time.Time) string {
	t.Helper()
	pods, err := spireServerPods(t)
	if err != nil {
		t.Logf("list the SPIRE server pods of %s: %v", spireCluster, err)
		return ""
	}
	logs := map[string]string{}
	for _, pod := range pods {
		logs[pod] = m9PodLog(t, spireCluster, spireNamespace, pod, container, since)
	}
	return joinSpireLogs(logs)
}
