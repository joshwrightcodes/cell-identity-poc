// Package pklrender evaluates config/pkl through pkl-go.
package pklrender

import (
	"context"
	"errors"
	"os/exec"

	"github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
)

// Find returns the path of the pkl binary.
func Find() (string, error) { return exec.LookPath("pkl") }

// Backend evaluates the Pkl project in Dir.
type Backend struct {
	Dir string
	Pkl string
}

// Name is "pkl".
func (b *Backend) Name() string { return "pkl" }

// Render is not written yet.
func (b *Backend) Render(context.Context, string, *facts.Recorder) (render.Output, error) {
	return render.Output{}, errors.New("not written yet")
}
