package admission

import (
	"slices"
	"testing"
)

func TestParseSubjectsCellAndPlaneForms(t *testing.T) {
	cell := "cell-identity-system/celld=celld argocd/argocd-agent=argocd-agent observability-system/otel-uplink=otel mesh-view-system/mesh-view=mesh-view"
	plane := "cp/otel=observability-system/otel-uplink envd=envd-system/envd cp/gateway=gateway-system/cell-gateway"
	got, err := ParseSubjects(cell, plane)
	if err != nil {
		t.Fatal(err)
	}
	want := []Subject{
		{"argocd", "argocd-agent"},
		{"cell-identity-system", "celld"},
		{"envd-system", "envd"},
		{"gateway-system", "cell-gateway"},
		{"mesh-view-system", "mesh-view"},
		{"observability-system", "otel-uplink"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("subjects = %v, want %v (sorted, one entry for each account)", got, want)
	}
	if u := want[0].User(); u != "system:serviceaccount:argocd:argocd-agent" {
		t.Errorf("User = %q", u)
	}
	none, err := ParseSubjects("", "")
	if err != nil || len(none) != 0 {
		t.Errorf("empty lists = %v, %v", none, err)
	}
}

func TestParseSubjectsRefusesBadEntry(t *testing.T) {
	cases := []struct{ name, cell, plane string }{
		{"cell without name", "argocd/argocd-agent", ""},
		{"cell without slash", "argocd=argocd-agent", ""},
		{"cell empty account", "argocd/=x", ""},
		{"cell upper case", "Argocd/agent=x", ""},
		{"cell in plane form", "", "x=argocd"},
		{"plane without name", "", "=envd-system/envd"},
		{"plane without equals", "", "envd-system/envd"},
		{"plane bad account", "", "envd=envd-system/en_vd"},
		{"plane in cell form", "", "envd-system/envd="},
	}
	for _, tc := range cases {
		if got, err := ParseSubjects(tc.cell, tc.plane); err == nil {
			t.Errorf("%s: accepted, got %v", tc.name, got)
		}
	}
}
