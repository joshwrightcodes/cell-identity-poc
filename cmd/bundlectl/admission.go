package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/joshwrightcodes/cell-identity-poc/internal/admission"
)

// cmdAdmission prints the admission objects of one cluster as YAML documents. Role cell reads its
// accounts from SPIRE_CELL_SUBJECTS, and the other roles from SPIRE_LOCAL_WORKLOADS. A cell env file
// has no SPIRE_CELL_SUBJECTS, so the caller exports the one of SPIRE_SERVER_CLUSTER.
func cmdAdmission(f flags, out io.Writer) error {
	if len(f.entries) != 0 {
		return errors.New("admission takes no arguments")
	}
	if err := checkTarget(f.cluster); err != nil {
		return fmt.Errorf("--cluster: %w", err)
	}
	rules, err := admission.Load()
	if err != nil {
		return err
	}
	if _, ok := rules.Roles[f.role]; !ok {
		return fmt.Errorf("unknown role %q", f.role)
	}
	name, cell, local := "SPIRE_LOCAL_WORKLOADS", "", os.Getenv("SPIRE_LOCAL_WORKLOADS")
	if f.role == admission.RoleCell {
		name, cell, local = "SPIRE_CELL_SUBJECTS", os.Getenv("SPIRE_CELL_SUBJECTS"), ""
	}
	subjects, err := admission.ParseSubjects(cell, local)
	if err != nil {
		return err
	}
	if len(subjects) == 0 {
		return fmt.Errorf("role %s needs %s, and it is empty", f.role, name)
	}
	docs, err := admission.Render(rules, admission.Inputs{Role: f.role, Cluster: f.cluster, Subjects: subjects, WarnOnly: f.warnOnly})
	if err != nil {
		return err
	}
	return admission.Encode(out, docs)
}
