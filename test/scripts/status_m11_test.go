package scripts

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// keysetsPlane is healthyPlane with the key sets of mgmtd at recovery 1.2, mgmt-keys 1.1 and env-roots 1.3, and the cells at the versions in the
// arguments. over changes fields of the plane.
func keysetsPlane(c1, c2 map[string]any, over map[string]any) string {
	mgmt := map[string]any{"recovery": dirVersion(1, 2), "mgmt-keys": dirVersion(1, 1), "env-roots": dirVersion(1, 3)}
	return healthyPlane(func(m map[string]any) {
		m["keySets"] = mgmt
		m["envdKeySets"] = dirVersion(1, 2)
		m["envdEpoch"] = 4
		m["behind"] = false
		m["cells"] = []any{planeCell("dev-cell-1", c1), planeCell("dev-cell-2", c2)}
		for k, v := range over {
			m[k] = v
		}
	})
}

// cellAtMgmtd is the over field of a cell that holds the key sets of keysetsPlane and the epoch 4.
func cellAtMgmtd(over map[string]any) map[string]any {
	c := map[string]any{"keySets": map[string]any{"recovery": dirVersion(1, 2), "mgmt-keys": dirVersion(1, 1), "env-roots": dirVersion(1, 3)}, "epoch": 4}
	for k, v := range over {
		c[k] = v
	}
	return c
}

// statusRoot returns a build root for the status script with the files of the map, and its path as a variable setting.
func statusRoot(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	root := t.TempDir()
	for _, c := range []string{"management", "dev-cp", "dev-cell-1", "dev-cell-2"} {
		files = mapsMerge(files, map[string]string{c + "/bundles/admission/manifests.yaml": admissionRenderStub})
	}
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root, "POC_BUILD_ROOT=" + root
}

func mapsMerge(a, b map[string]string) map[string]string {
	out := map[string]string{}
	maps.Copy(out, b)
	maps.Copy(out, a)
	return out
}

func lagFile(entries map[string]time.Duration) string {
	m := map[string]int64{}
	for k, ago := range entries {
		m[k] = time.Now().Add(-ago).Unix()
	}
	out, _ := json.Marshal(m)
	return string(out)
}

func keysetsOf(byName map[string]map[string]any) map[string]any {
	return byName["management"]["management"].(map[string]any)["keysets"].(map[string]any)
}

// TestStatusKeysetsFields: the management object reports the held version of each class for mgmtd and each cell, the epoch, behind, the held
// cluster keys and the retired roots with their days left. The dev-cp gateway reports restoring and recordFramesRefused.
func TestStatusKeysetsFields(t *testing.T) {
	t.Parallel()
	notAfter := time.Now().Add(10*24*time.Hour + time.Hour).UTC().Format(time.RFC3339)
	_, buildEnv := statusRoot(t, map[string]string{"pki/retired-roots.env": "ROOT_SHA256=" + strings.Repeat("a", 64) + " NOT_AFTER=" + notAfter + " RETIRED_AT=2026-12-01T00:00:00Z\n" +
		"ROOT_SHA256=" + strings.Repeat("b", 64) + " NOT_AFTER=unknown RETIRED_AT=2026-12-02T00:00:00Z\n"})
	held := `[{"cell":"dev-cell-2","jwksSHA256":"` + strings.Repeat("c", 64) + `","added":"2026-12-05T01:00:00Z","fetchedAt":"2026-12-05T01:00:00Z","statement":{}}]`
	gw := healthyGateway(func(m map[string]any) {
		m["restoring"] = false
		m["recordFramesRefused"] = map[string]any{}
	})
	byName, _, _, code := runStatus(t, buildEnv, "STUB_EPOCH={\"epoch\":4}", "STUB_KEYS_HELD="+held, "STUB_GW_STATUS="+gw,
		"STUB_MGMT_STATUS="+keysetsPlane(cellAtMgmtd(nil), cellAtMgmtd(nil), nil))
	if code != 0 {
		t.Fatalf("exit %d, problems %q", code, problemsOf(byName["management"]))
	}
	k := keysetsOf(byName)
	mgmtd := k["mgmtd"].(map[string]any)
	if v := mgmtd["versions"].(map[string]any)["env-roots"].(map[string]any); v["counter"] != float64(3) || mgmtd["epoch"] != float64(4) || mgmtd["behind"] != false {
		t.Errorf("mgmtd = %v, want env-roots 1.3, epoch 4 and behind false", mgmtd)
	}
	if envd := k["envd"].(map[string]any); envd["epoch"] != float64(4) || envd["recovery"].(map[string]any)["counter"] != float64(2) {
		t.Errorf("envd = %v, want recovery 1.2 and epoch 4", envd)
	}
	cells := k["cells"].([]any)
	if len(cells) != 2 {
		t.Fatalf("cells = %v, want 2", cells)
	}
	for _, c := range cells {
		cell := c.(map[string]any)
		if cell["versions"].(map[string]any)["mgmt-keys"].(map[string]any)["counter"] != float64(1) || cell["epoch"] != float64(4) || cell["connected"] != true {
			t.Errorf("cell = %v, want mgmt-keys 1.1, epoch 4 and connected", cell)
		}
		if len(cell["lagSince"].(map[string]any)) != 0 {
			t.Errorf("cell %v has a lag", cell["name"])
		}
	}
	if hk := k["heldKeys"].([]any); len(hk) != 1 || hk[0].(map[string]any)["cell"] != "dev-cell-2" || hk[0].(map[string]any)["jwksSHA256"] != strings.Repeat("c", 64) {
		t.Errorf("heldKeys = %v", k["heldKeys"])
	}
	rr := k["retiredRoots"].([]any)
	if len(rr) != 2 || rr[0].(map[string]any)["rootSha256"] != strings.Repeat("a", 64) || rr[0].(map[string]any)["daysLeft"] != float64(10) || rr[1].(map[string]any)["daysLeft"] != nil {
		t.Errorf("retiredRoots = %v, want 10 days left for the first and none for the second", rr)
	}
	g := byName["dev-cp"]["gateway"].(map[string]any)
	if v, has := g["restoring"]; !has || v != false {
		t.Errorf("gateway restoring = %v (present %v), want false", v, has)
	}
	if v, ok := g["recordFramesRefused"].(map[string]any); !ok || len(v) != 0 {
		t.Errorf("gateway recordFramesRefused = %v, want an empty object", g["recordFramesRefused"])
	}
}

// TestStatusKeysetsConditions: one case for each condition that fails the run, and the neighbours that do not.
func TestStatusKeysetsConditions(t *testing.T) {
	t.Parallel()
	behindEnv := cellAtMgmtd(map[string]any{"keySets": map[string]any{"recovery": dirVersion(1, 2), "mgmt-keys": dirVersion(1, 1), "env-roots": dirVersion(1, 2)}})
	for _, tc := range []struct {
		name  string
		lag   map[string]time.Duration // the first sight of a gap, before the run
		plane func() string
		gw    func() string // built in the subtest: the time of a parallel subtest is its start, not the build of the table
		want  []string      // empty: the run passes
		deny  []string
	}{
		{name: "a connected cell lags for 11 minutes", lag: map[string]time.Duration{"dev-cell-2 env-roots": 11 * time.Minute},
			plane: func() string { return keysetsPlane(cellAtMgmtd(nil), behindEnv, nil) },
			want:  []string{"dev-cell-2 lags in the key set env-roots since", "more than 10 minutes", "CELL=dev-cell-2 mise run cell:restart"}},
		{name: "a connected cell lags for 5 minutes", lag: map[string]time.Duration{"dev-cell-2 env-roots": 5 * time.Minute},
			plane: func() string { return keysetsPlane(cellAtMgmtd(nil), behindEnv, nil) }, deny: []string{"lags in the key set"}},
		{name: "a gap that the script sees for the first time", plane: func() string { return keysetsPlane(cellAtMgmtd(nil), behindEnv, nil) }, deny: []string{"lags in the key set"}},
		{name: "a cell that holds no env-roots set for 11 minutes", lag: map[string]time.Duration{"dev-cell-2 env-roots": 11 * time.Minute},
			plane: func() string {
				return keysetsPlane(cellAtMgmtd(nil), map[string]any{"keySets": map[string]any{"recovery": dirVersion(1, 2), "mgmt-keys": dirVersion(1, 1)}, "epoch": 4}, nil)
			},
			want: []string{"dev-cell-2 lags in the key set env-roots"}},
		{name: "a cell one epoch behind for 11 minutes", lag: map[string]time.Duration{"dev-cell-2 epoch": 11 * time.Minute},
			plane: func() string { return keysetsPlane(cellAtMgmtd(nil), cellAtMgmtd(map[string]any{"epoch": 3}), nil) },
			want:  []string{"dev-cell-2 lags in the key set epoch"}},
		{name: "a cell that is not connected", lag: map[string]time.Duration{"dev-cell-2 env-roots": 11 * time.Minute},
			plane: func() string {
				return keysetsPlane(cellAtMgmtd(nil), cellAtMgmtd(map[string]any{"keySets": behindEnv["keySets"], "lastStatusAt": timeAgo(5 * time.Minute)}), nil)
			},
			want: []string{"no status from the celld of dev-cell-2"}, deny: []string{"lags in the key set"}},
		{name: "a cell that is ahead of mgmtd", lag: map[string]time.Duration{"dev-cell-2 env-roots": 11 * time.Minute},
			plane: func() string {
				return keysetsPlane(cellAtMgmtd(nil), cellAtMgmtd(map[string]any{"keySets": map[string]any{"recovery": dirVersion(1, 2), "mgmt-keys": dirVersion(1, 1), "env-roots": dirVersion(1, 4)}}), nil)
			},
			deny: []string{"lags in the key set"}},
		{name: "mgmtd is behind", plane: func() string {
			return keysetsPlane(cellAtMgmtd(nil), cellAtMgmtd(nil), map[string]any{"behind": true, "marks": []any{map[string]any{"name": "env-roots", "held": "1.3", "reported": "1.4"}}})
		}, want: []string{"mgmtd is behind and signs nothing", "env-roots: held 1.3, reported 1.4", "mise run mgmt:resume"}},
		{name: "the gateway restores for 6 minutes", plane: func() string { return keysetsPlane(cellAtMgmtd(nil), cellAtMgmtd(nil), nil) },
			gw: func() string {
				return healthyGateway(func(m map[string]any) { m["restoring"] = true; m["restoredAt"] = timeAgo(6 * time.Minute) })
			},
			want: []string{"the gateway runs on a restored store", "more than 5 minutes"}},
		{name: "the gateway restores for 2 minutes", plane: func() string { return keysetsPlane(cellAtMgmtd(nil), cellAtMgmtd(nil), nil) },
			gw: func() string {
				return healthyGateway(func(m map[string]any) { m["restoring"] = true; m["restoredAt"] = timeAgo(2 * time.Minute) })
			}, deny: []string{"restored store"}},
		{name: "the gateway names a cell in recordFramesRefused", plane: func() string { return keysetsPlane(cellAtMgmtd(nil), cellAtMgmtd(nil), nil) },
			gw: func() string {
				return healthyGateway(func(m map[string]any) {
					m["recordFramesRefused"] = map[string]any{"dev-cell-2": map[string]any{"at": timeAgo(time.Minute), "revision": dirVersion(1, 9), "bytes": 70000}}
				})
			},
			want: []string{"the record frame 1.9 of dev-cell-2", "70000 bytes", "frame limit"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{}
			if tc.lag != nil {
				files["status/keysets-lag.json"] = lagFile(tc.lag)
			}
			_, buildEnv := statusRoot(t, files)
			args := []string{buildEnv, "STUB_EPOCH={\"epoch\":4}", "STUB_MGMT_STATUS=" + tc.plane()}
			if tc.gw != nil {
				args = append(args, "STUB_GW_STATUS="+tc.gw())
			}
			byName, _, _, code := runStatus(t, args...)
			all := problemsOf(byName["management"]) + "\n" + problemsOf(byName["dev-cp"])
			if len(tc.want) == 0 {
				if code != 0 {
					t.Errorf("exit %d, want 0. Problems: %s", code, all)
				}
			} else {
				if code != 1 {
					t.Errorf("exit %d, want 1", code)
				}
				for _, w := range tc.want {
					if !strings.Contains(all, w) {
						t.Errorf("problems %q lack %q", all, w)
					}
				}
			}
			for _, d := range tc.deny {
				if strings.Contains(all, d) {
					t.Errorf("problems %q hold %q", all, d)
				}
			}
		})
	}
}

// TestStatusKeysetsLagFile: the script keeps the time of the first sight of each gap in build/status/keysets-lag.json, keeps it while the gap lasts
// and drops it when the gap closes.
func TestStatusKeysetsLagFile(t *testing.T) {
	t.Parallel()
	root, buildEnv := statusRoot(t, map[string]string{"status/keysets-lag.json": lagFile(map[string]time.Duration{"dev-cell-2 env-roots": 3 * time.Minute, "dev-cell-1 recovery": 3 * time.Minute})})
	behindEnv := cellAtMgmtd(map[string]any{"keySets": map[string]any{"recovery": dirVersion(1, 2), "mgmt-keys": dirVersion(1, 1), "env-roots": dirVersion(1, 2)}})
	runStatus(t, buildEnv, "STUB_EPOCH={\"epoch\":4}", "STUB_MGMT_STATUS="+keysetsPlane(cellAtMgmtd(nil), behindEnv, nil))
	raw, err := os.ReadFile(filepath.Join(root, "status", "keysets-lag.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]int64
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("keysets-lag.json is %q: %v", raw, err)
	}
	if len(got) != 1 {
		t.Fatalf("keysets-lag.json = %v, want only the open gap", got)
	}
	if at := got["dev-cell-2 env-roots"]; time.Since(time.Unix(at, 0)) < 2*time.Minute || time.Since(time.Unix(at, 0)) > 4*time.Minute {
		t.Errorf("the first sight of the gap is %v ago, want about 3 minutes", time.Since(time.Unix(at, 0)))
	}
}
