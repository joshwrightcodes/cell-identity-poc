package scripts

import (
	"strings"
	"testing"
	"time"
)

// dirVersion is a directory version as mgmt -- status prints it.
func dirVersion(epoch, counter int) map[string]any {
	return map[string]any{"epoch": epoch, "counter": counter}
}

// approverPlane is healthyPlane with a directory at version 1.3 that mgmtd adopted adopted ago, and each cell at the version in the arguments.
// A nil version leaves the field out, as celld does until it holds a directory. over replaces fields of the second cell.
func approverPlane(adopted time.Duration, v1, v2 map[string]any, over2 map[string]any) string {
	return healthyPlane(func(m map[string]any) {
		c1, c2 := map[string]any{}, map[string]any{}
		if v1 != nil {
			c1["approvers"] = v1
		}
		if v2 != nil {
			c2["approvers"] = v2
		}
		for k, v := range over2 {
			c2[k] = v
		}
		m["approvers"] = dirVersion(1, 3)
		m["approversAdoptedAt"] = timeAgo(adopted)
		m["cells"] = []any{planeCell("dev-cell-1", c1), planeCell("dev-cell-2", c2)}
	})
}

// TestStatusApproversFields: the management object reports the version of the directory of mgmtd with the time of its adoption, and the
// version that each cell reported. A plane with no directory reports null for each, and fails nothing.
func TestStatusApproversFields(t *testing.T) {
	t.Parallel()
	mgmtField := func(byName map[string]map[string]any) map[string]any {
		return byName["management"]["management"].(map[string]any)
	}
	t.Run("a directory in every cell", func(t *testing.T) {
		t.Parallel()
		byName, _, _, code := runStatus(t, "STUB_MGMT_STATUS="+approverPlane(time.Hour, dirVersion(1, 3), dirVersion(1, 3), nil))
		if code != 0 {
			t.Fatalf("exit %d, problems %q", code, problemsOf(byName["management"]))
		}
		m := mgmtField(byName)
		if v, _ := m["approvers"].(map[string]any); v["epoch"] != float64(1) || v["counter"] != float64(3) {
			t.Errorf("approvers = %v, want 1.3", m["approvers"])
		}
		if at, _ := m["approversAdoptedAt"].(string); at == "" {
			t.Errorf("approversAdoptedAt = %v, want the time of the adoption", m["approversAdoptedAt"])
		}
		for _, c := range m["cells"].([]any) {
			cell := c.(map[string]any)
			if v, _ := cell["approvers"].(map[string]any); v["counter"] != float64(3) {
				t.Errorf("cell %v approvers = %v, want 1.3", cell["name"], cell["approvers"])
			}
		}
	})
	t.Run("a pending directory", func(t *testing.T) {
		t.Parallel()
		plane := healthyPlane(func(m map[string]any) {
			m["approvers"] = dirVersion(1, 3)
			m["approversAdoptedAt"] = timeAgo(time.Hour)
			m["pendingApprovers"] = dirVersion(1, 4)
			m["cells"] = []any{planeCell("dev-cell-1", map[string]any{"approvers": dirVersion(1, 3)}), planeCell("dev-cell-2", map[string]any{"approvers": dirVersion(1, 3)})}
		})
		byName, _, _, _ := runStatus(t, "STUB_MGMT_STATUS="+plane)
		if v, _ := mgmtField(byName)["pendingApprovers"].(map[string]any); v["counter"] != float64(4) {
			t.Errorf("pendingApprovers = %v, want 1.4", mgmtField(byName)["pendingApprovers"])
		}
	})
	t.Run("no directory", func(t *testing.T) {
		t.Parallel()
		byName, _, _, code := runStatus(t)
		if code != 0 {
			t.Fatalf("exit %d, problems %q", code, problemsOf(byName["management"]))
		}
		m := mgmtField(byName)
		if v, has := m["approvers"]; !has || v != nil {
			t.Errorf("approvers = %v (present %v), want null", v, has)
		}
		if v, has := m["approversAdoptedAt"]; !has || v != nil {
			t.Errorf("approversAdoptedAt = %v (present %v), want null", v, has)
		}
		for _, c := range m["cells"].([]any) {
			if v, has := c.(map[string]any)["approvers"]; !has || v != nil {
				t.Errorf("cell approvers = %v (present %v), want null", v, has)
			}
		}
	})
}

// TestStatusApproversConditions: a cell that is bound and connected fails the run when it holds no directory while mgmtd holds one, and when it
// holds an older version for more than 10 minutes after the adoption. The 10 minutes count from approversAdoptedAt. A newer or an equal version,
// a cell that is not connected, and a plane with no directory fail nothing.
func TestStatusApproversConditions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		plane func() string // built when the case runs, because its times are ages from that moment
		want  []string      // empty: the run passes
		deny  []string
	}{
		{name: "every cell at the version of mgmtd", plane: func() string { return approverPlane(time.Hour, dirVersion(1, 3), dirVersion(1, 3), nil) }},
		{name: "a cell that holds no directory", plane: func() string { return approverPlane(time.Hour, dirVersion(1, 3), nil, nil) },
			want: []string{"dev-cell-2 reports no approver directory", "mgmtd holds version 1.3", "CELL=dev-cell-2 mise run cell:up"}},
		{name: "a cell that holds no directory right after the adoption", plane: func() string { return approverPlane(time.Minute, dirVersion(1, 3), nil, nil) },
			want: []string{"dev-cell-2 reports no approver directory"}},
		{name: "a cell one change behind for 11 minutes", plane: func() string { return approverPlane(11*time.Minute, dirVersion(1, 3), dirVersion(1, 2), nil) },
			want: []string{"dev-cell-2 holds approver directory version 1.2", "since", "more than 10 minutes"}},
		{name: "a cell one epoch behind for 11 minutes", plane: func() string { return approverPlane(11*time.Minute, dirVersion(1, 3), dirVersion(0, 9), nil) },
			want: []string{"dev-cell-2 holds approver directory version 0.9"}},
		{name: "a cell one change behind for 11 minutes gets no delete advice", plane: func() string { return approverPlane(11*time.Minute, dirVersion(1, 3), dirVersion(1, 2), nil) },
			want: []string{"catches up on its next record frame", "approvers_refused", "mise run gate:m10:repair"}, deny: []string{"delete configmap", "drops the held floor"}},
		{name: "a cell nine changes behind", plane: func() string {
			return healthyPlane(func(m map[string]any) {
				m["approvers"] = dirVersion(1, 12)
				m["approversAdoptedAt"] = timeAgo(11 * time.Minute)
				m["cells"] = []any{planeCell("dev-cell-1", map[string]any{"approvers": dirVersion(1, 12)}), planeCell("dev-cell-2", map[string]any{"approvers": dirVersion(1, 3)})}
			})
		}, want: []string{"more than 8 changes behind", "drops the held floor", "delete configmap approval-state",
			"scripts/harness-replicas.sh dev-cell-2 cell-identity-system deployment/celld 0", "wait --for=delete pod", "scripts/harness-replicas.sh dev-cell-2 cell-identity-system deployment/celld 1"},
			deny: []string{"catches up", "cell:restart"}},
		{name: "a cell eight changes behind", plane: func() string {
			return healthyPlane(func(m map[string]any) {
				m["approvers"] = dirVersion(1, 11)
				m["approversAdoptedAt"] = timeAgo(11 * time.Minute)
				m["cells"] = []any{planeCell("dev-cell-1", map[string]any{"approvers": dirVersion(1, 11)}), planeCell("dev-cell-2", map[string]any{"approvers": dirVersion(1, 3)})}
			})
		}, want: []string{"catches up on its next record frame"}, deny: []string{"delete configmap"}},
		{name: "mgmtd holds no directory and a cell holds one", plane: func() string {
			return healthyPlane(func(m map[string]any) {
				m["cells"] = []any{planeCell("dev-cell-1", map[string]any{"approvers": dirVersion(1, 3)}), planeCell("dev-cell-2", nil)}
			})
		}, want: []string{"dev-cell-1 holds approver directory version 1.3, and mgmtd holds none", "mise run approvers -- restore"}},
		{name: "a cell one change behind for 5 minutes", plane: func() string { return approverPlane(5*time.Minute, dirVersion(1, 3), dirVersion(1, 2), nil) }, deny: []string{"approver directory"}},
		{name: "a cell ahead of mgmtd", plane: func() string { return approverPlane(time.Hour, dirVersion(1, 3), dirVersion(1, 4), nil) }, deny: []string{"approver directory"}},
		{name: "a lagging cell with no status for 5 minutes", plane: func() string {
			return approverPlane(time.Hour, dirVersion(1, 3), dirVersion(1, 1), map[string]any{"lastStatusAt": timeAgo(5 * time.Minute)})
		},
			want: []string{"no status from the celld of dev-cell-2"}, deny: []string{"approver directory"}},
		{name: "a cell with no directory and no status for 5 minutes", plane: func() string {
			return approverPlane(time.Hour, dirVersion(1, 3), nil, map[string]any{"lastStatusAt": timeAgo(5 * time.Minute)})
		},
			want: []string{"no status from the celld of dev-cell-2"}, deny: []string{"approver directory"}},
		{name: "an unbound lagging cell", plane: func() string {
			return approverPlane(time.Hour, dirVersion(1, 3), dirVersion(1, 1), map[string]any{"bound": false})
		},
			want: []string{"dev-cell-2 is not bound"}, deny: []string{"approver directory"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			byName, _, _, code := runStatus(t, "STUB_MGMT_STATUS="+tc.plane())
			problems := problemsOf(byName["management"])
			for _, d := range tc.deny {
				if strings.Contains(problems, d) {
					t.Errorf("the problems of management %q hold %q", problems, d)
				}
			}
			if len(tc.want) == 0 {
				if len(tc.deny) == 0 && (code != 0 || byName["management"]["ok"] != true) {
					t.Errorf("exit %d, problems %q, want a pass", code, problems)
				}
				return
			}
			if code != 1 || byName["management"]["ok"] != false {
				t.Errorf("exit %d, ok %v, want exit 1 and a failed management object", code, byName["management"]["ok"])
			}
			for _, w := range tc.want {
				if !strings.Contains(problems, w) {
					t.Errorf("the problems of management %q lack %q", problems, w)
				}
			}
		})
	}
}
