package render_test

import (
	"context"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/cuerender"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
)

// The benchmarks render one cluster from the fixture facts:
//   - cold: a new backend for each render, as one bundlectl render does.
//   - warm: one backend for all renders, as one hydrate of every cluster would. CUE keeps the built package.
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
