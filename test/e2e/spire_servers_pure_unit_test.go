package e2e

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSpireServerNames(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"1", []string{"spire-server-0"}},
		{"2\n", []string{"spire-server-0", "spire-server-1"}},
		{" 3 ", []string{"spire-server-0", "spire-server-1", "spire-server-2"}},
	} {
		got, err := spireServerNames(c.in)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("spireServerNames(%q) = %v, %v, want %v", c.in, got, err, c.want)
		}
	}
	for _, in := range []string{"", "0", "-1", "two", "2 1"} {
		if got, err := spireServerNames(in); err == nil {
			t.Errorf("spireServerNames(%q) = %v, want an error", in, got)
		}
	}
}

func TestJoinSpireLogs(t *testing.T) {
	got := joinSpireLogs(map[string]string{
		"spire-server-1": `{"msg":"b"}`,
		"spire-server-0": "{\"msg\":\"a\"}\n",
		"spire-server-2": "",
	})
	want := "{\"msg\":\"a\"}\n{\"msg\":\"b\"}\n"
	if got != want {
		t.Errorf("joinSpireLogs = %q, want %q", got, want)
	}
	if got := joinSpireLogs(nil); got != "" {
		t.Errorf("joinSpireLogs(nil) = %q, want empty", got)
	}
}

func TestSpireServersWithout(t *testing.T) {
	pods := []string{"spire-server-0", "spire-server-1", "spire-server-2"}
	has := func(l string) bool { return strings.Contains(l, "records reloaded") }
	logs := map[string]string{
		"spire-server-0": "records reloaded\n",
		"spire-server-1": "configured\n",
		"spire-server-9": "records reloaded\n",
	}
	if got, want := spireServersWithout(pods, logs, has), []string{"spire-server-1", "spire-server-2"}; !slices.Equal(got, want) {
		t.Errorf("spireServersWithout = %v, want %v", got, want)
	}
	logs["spire-server-1"] = "records reloaded"
	logs["spire-server-2"] = "records reloaded"
	if got := spireServersWithout(pods, logs, has); len(got) != 0 {
		t.Errorf("spireServersWithout = %v, want none", got)
	}
}

func TestSpireLatest(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	pods := []string{"spire-server-0", "spire-server-1"}
	for _, at := range []map[string]time.Time{
		{"spire-server-0": t0.Add(5 * time.Second), "spire-server-1": t0},
		{"spire-server-0": t0, "spire-server-1": t0.Add(5 * time.Second)},
	} {
		got, missing := spireLatest(pods, at)
		if !got.Equal(t0.Add(5*time.Second)) || len(missing) != 0 {
			t.Errorf("spireLatest(%v) = %s, %v, want %s and no missing pod", at, got, missing, t0.Add(5*time.Second))
		}
	}
	got, missing := spireLatest(pods, map[string]time.Time{"spire-server-0": t0, "spire-server-1": {}})
	if !got.IsZero() || !slices.Equal(missing, []string{"spire-server-1"}) {
		t.Errorf("spireLatest with a zero time = %s, %v, want zero and spire-server-1", got, missing)
	}
	got, missing = spireLatest(pods, map[string]time.Time{"spire-server-1": t0, "spire-server-7": t0.Add(time.Hour)})
	if !got.IsZero() || !slices.Equal(missing, []string{"spire-server-0"}) {
		t.Errorf("spireLatest with a missing pod = %s, %v, want zero and spire-server-0", got, missing)
	}
}
