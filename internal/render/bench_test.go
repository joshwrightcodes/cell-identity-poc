package render_test

import (
	"context"
	"os"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/cuerender"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/pklrender"
)

// The benchmarks render one cluster from the fixture facts:
//   - cold: a new backend for each render, as one bundlectl render does. For Pkl this starts the pkl process.
//   - warm: one backend for all renders, as one hydrate of every cluster would. CUE keeps the built package,
//     Pkl keeps the pkl process and the loaded project.
//
// Go counts only the memory of this process; the pkl process is measured apart (see the design note).
func benchClusters() []string { return []string{"management", "dev-cp", "dev-cell-1"} }

func benchFacts(b *testing.B) facts.Fixture {
	b.Helper()
	f, err := facts.ReadFixture(refDir + "/facts.json")
	if err != nil {
		b.Fatal(err)
	}
	return f
}

func benchRender(b *testing.B, be render.Backend, cluster string, f facts.Fixture) {
	b.Helper()
	if _, err := be.Render(context.Background(), cluster, facts.NewRecorder(f)); err != nil {
		b.Fatal(err)
	}
}

func BenchmarkCUEWarm(b *testing.B) {
	f := benchFacts(b)
	for _, c := range benchClusters() {
		b.Run(c, func(b *testing.B) {
			be := &cuerender.Backend{Dir: root + "/config/cue"}
			benchRender(b, be, c, f)
			b.ReportAllocs()
			for b.Loop() {
				benchRender(b, be, c, f)
			}
			b.ReportMetric(float64(be.Rounds), "rounds")
		})
	}
}

func BenchmarkCUECold(b *testing.B) {
	f := benchFacts(b)
	for _, c := range benchClusters() {
		b.Run(c, func(b *testing.B) {
			b.ReportAllocs()
			var rounds int
			for b.Loop() {
				be := &cuerender.Backend{Dir: root + "/config/cue"}
				benchRender(b, be, c, f)
				rounds = be.Rounds
			}
			b.ReportMetric(float64(rounds), "rounds")
		})
	}
}

func pklPath(b *testing.B) string {
	b.Helper()
	p, err := pklrender.Find()
	if err != nil || os.Getenv("SPIKE_PKL") != "1" {
		b.Skip("needs pkl and SPIKE_PKL=1")
	}
	return p
}

func BenchmarkPklCold(b *testing.B) {
	p, f := pklPath(b), benchFacts(b)
	for _, c := range benchClusters() {
		b.Run(c, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				be := &pklrender.Backend{Dir: root + "/config/pkl", Pkl: p}
				benchRender(b, be, c, f)
				_ = be.Close()
			}
		})
	}
}

func BenchmarkPklWarm(b *testing.B) {
	p, f := pklPath(b), benchFacts(b)
	for _, c := range benchClusters() {
		b.Run(c, func(b *testing.B) {
			be := &pklrender.Backend{Dir: root + "/config/pkl", Pkl: p}
			defer be.Close()
			benchRender(b, be, c, f)
			b.ReportAllocs()
			var reads int
			for b.Loop() {
				benchRender(b, be, c, f)
				reads = be.Reads
			}
			b.ReportMetric(float64(reads), "reads")
		})
	}
}
