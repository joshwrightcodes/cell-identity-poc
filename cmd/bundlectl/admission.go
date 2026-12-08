package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/joshwrightcodes/cell-identity-poc/internal/admission"
)

// cmdAdmission prints the admission objects of one cluster as YAML documents. The accounts come from
// SPIRE_CELL_SUBJECTS and SPIRE_LOCAL_WORKLOADS of the cell env file.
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
	subjects, err := admission.ParseSubjects(os.Getenv("SPIRE_CELL_SUBJECTS"), os.Getenv("SPIRE_LOCAL_WORKLOADS"))
	if err != nil {
		return err
	}
	docs, err := admission.Render(rules, admission.Inputs{Role: f.role, Cluster: f.cluster, Subjects: subjects, WarnOnly: f.warnOnly})
	if err != nil {
		return err
	}
	return admission.Encode(out, docs)
}
