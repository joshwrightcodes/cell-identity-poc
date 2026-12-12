package main

import (
	"strings"
	"testing"
)

func TestBundlectlAdmissionPrintsYAML(t *testing.T) {
	t.Setenv("SPIRE_CELL_SUBJECTS", "cell-identity-system/celld=celld argocd/argocd-agent=argocd-agent")
	t.Setenv("SPIRE_LOCAL_WORKLOADS", "envd=envd-system/envd")
	for _, role := range []string{"cell", "cp", "open"} {
		out := mustRun(t, "", "admission", "--role", role, "--cluster", "dev-cell-1")
		if out != "" && !strings.HasPrefix(out, "---\n") {
			t.Errorf("role %s: output %q is not a YAML stream", role, out)
		}
	}
	mustRun(t, "", "admission", "--role", "cell", "--cluster", "dev-cell-1", "--warn-only")

	t.Setenv("SPIRE_CELL_SUBJECTS", "")
	code, out := runCLI(t, "", "admission", "--role", "cell", "--cluster", "dev-cell-1")
	if code == 0 || !strings.Contains(errorLine(t, out), "SPIRE_CELL_SUBJECTS") {
		t.Errorf("role cell with no cell subjects: exit %d, output %q", code, out)
	}
	t.Setenv("SPIRE_CELL_SUBJECTS", "argocd/argocd-agent=argocd-agent")
	t.Setenv("SPIRE_LOCAL_WORKLOADS", "")
	code, out = runCLI(t, "", "admission", "--role", "cp", "--cluster", "dev-cp")
	if code == 0 || !strings.Contains(errorLine(t, out), "SPIRE_LOCAL_WORKLOADS") {
		t.Errorf("role cp with no local workloads: exit %d, output %q", code, out)
	}
	t.Setenv("SPIRE_LOCAL_WORKLOADS", "envd=envd-system/envd")
	t.Setenv("SPIRE_CELL_SUBJECTS", "celld")
	mustRun(t, "", "admission", "--role", "cp", "--cluster", "dev-cp")

	for name, args := range map[string][]string{
		"unknown role":   {"admission", "--role", "nope", "--cluster", "dev-cell-1"},
		"no cluster":     {"admission", "--role", "cell"},
		"bad cluster":    {"admission", "--role", "cell", "--cluster", "Dev_Cell"},
		"stray argument": {"admission", "--role", "cell", "--cluster", "dev-cell-1", "extra"},
		"unknown flag":   {"admission", "--role", "cell", "--cluster", "dev-cell-1", "--nope"},
	} {
		if code, out := runCLI(t, "", args...); code == 0 {
			t.Errorf("%s: exit 0, output %q", name, out)
		}
	}

	code, out = runCLI(t, "", "admission", "--role", "cell", "--cluster", "dev-cell-1")
	if code == 0 || !strings.Contains(errorLine(t, out), "cell subject") {
		t.Errorf("bad subject list: exit %d, output %q", code, out)
	}
}
