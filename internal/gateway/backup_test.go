package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/joshwrightcodes/cell-identity-poc/internal/gwapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

// copyFile copies src to dst with mode 0600.
func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
}

// openRestored opens a copy of the backup as a store in a new directory, the way the gateway does
// after cellgw restore-store.
func openRestored(t *testing.T, backup string, now func() time.Time, log *slog.Logger) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), StoreFileName)
	copyFile(t, backup, path)
	s, err := Open(context.Background(), path, nil, now, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func metaOf(t *testing.T, path, key string) (string, bool) {
	t.Helper()
	db, err := sql.Open("sqlite", copyDSN(path, "ro"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v sql.NullString
	err = db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return v.String, true
}

func TestBackupVacuumInto(t *testing.T) {
	f := newFixture(t)
	for i := 1; i <= 3; i++ {
		f.enqueue(i, cell1)
	}
	dir := t.TempDir()
	name, n, err := f.s.Backup(context.Background(), dir, f.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !BackupName(name) || n <= 0 {
		t.Fatalf("name %q, %d bytes", name, n)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("the directory holds %d files, want the backup only", len(entries))
	}
	r := openRestored(t, filepath.Join(dir, name), f.clk.Now, nil)
	if got, err := r.Depth(context.Background(), cell1); err != nil || got != 3 {
		t.Fatalf("the copy holds %d queued items, %v; want 3", got, err)
	}
	// The live store keeps working after the copy.
	f.enqueue(4, cell1)
}

func TestBackupMarksCopy(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	name, _, err := f.s.Backup(context.Background(), dir, f.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, ok := metaOf(t, filepath.Join(dir, name), "backup_of")
	if !ok || got != f.s.storeID {
		t.Fatalf("backup_of of the copy = %q, %v; want %q", got, ok, f.s.storeID)
	}
	if _, ok := metaOf(t, f.path, "backup_of"); ok {
		t.Fatal("the live store has meta backup_of")
	}
	if err := CheckBackup(context.Background(), filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	if err := CheckBackup(context.Background(), f.path); err == nil {
		t.Fatal("a live store passes as a backup")
	}
}

func TestBackupKeepsThree(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	var names []string
	for range 5 {
		f.clk.Advance(time.Minute)
		name, _, err := f.s.Backup(context.Background(), dir, f.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	list, err := Backups(dir)
	if err != nil || len(list) != BackupKeep {
		t.Fatalf("%v, %v; want %d backups", list, err, BackupKeep)
	}
	for i, b := range list {
		if b.Name != names[2+i] {
			t.Errorf("backup %d is %s, want %s", i, b.Name, names[2+i])
		}
	}
	// Two backups at one instant keep two names.
	a, _, _ := f.s.Backup(context.Background(), dir, f.clk.Now())
	b, _, _ := f.s.Backup(context.Background(), dir, f.clk.Now())
	if a == b {
		t.Fatal("two backups at the same time share a name")
	}
}

func TestBackupNoSpace(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	old := freeBytes
	t.Cleanup(func() { freeBytes = old })
	size, err := f.s.size(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	freeBytes = func(string) (uint64, error) { return 2*size - 1, nil }
	if _, _, err := f.s.Backup(context.Background(), dir, f.clk.Now()); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("below twice the size: %v, want ErrNoSpace", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("a refused backup left %d files", len(entries))
	}
	freeBytes = func(string) (uint64, error) { return 2 * size, nil }
	if _, _, err := f.s.Backup(context.Background(), dir, f.clk.Now()); err != nil {
		t.Fatalf("at twice the size: %v", err)
	}
}

func TestRestoredStoreRaisesEpoch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stored func(now time.Time) int64
		want   func(stored int64, now time.Time) uint64
	}{
		{"stored_above_now", func(now time.Time) int64 { return now.Unix() + 5000 },
			func(stored int64, _ time.Time) uint64 { return uint64(stored) + 1 }},
		{"now_above_stored", func(now time.Time) int64 { return now.Unix() - 5000 },
			func(_ int64, now time.Time) uint64 { return uint64(now.Unix()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			stored := tc.stored(f.clk.Now())
			if _, err := f.s.db.Exec(`UPDATE meta SET value = ? WHERE key = 'epoch'`, stored); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			name, _, err := f.s.Backup(context.Background(), dir, f.clk.Now())
			if err != nil {
				t.Fatal(err)
			}
			logs := &lockedBuf{}
			r := openRestored(t, filepath.Join(dir, name), f.clk.Now, slog.New(slog.NewJSONHandler(logs, nil)))
			if want := tc.want(stored, f.clk.Now()); r.Epoch() != want {
				t.Fatalf("epoch %d, want %d", r.Epoch(), want)
			}
			if r.Epoch() <= uint64(stored) {
				t.Fatalf("epoch %d is not above the stored epoch %d", r.Epoch(), stored)
			}
			if got, _ := metaOf(t, r.path, "epoch"); got != strconv.FormatUint(r.Epoch(), 10) {
				t.Fatalf("stored epoch %s, want %d", got, r.Epoch())
			}
		})
	}
}

// restoreEnv replaces the store of e with a restored copy of itself and returns the status call.
func restoreEnv(t *testing.T, e *gwEnv) {
	t.Helper()
	dir := t.TempDir()
	name, _, err := e.st.Backup(context.Background(), dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	path := e.st.path
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, suf := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(path + suf)
	}
	copyFile(t, filepath.Join(dir, name), path)
	st, err := Open(context.Background(), path, e.n, nil, slog.New(slog.NewJSONHandler(e.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e.st = st
}

func TestRestoredStoreRefusesHelloUntilSync(t *testing.T) {
	e := newGwEnv(t)
	restoreEnv(t, e)
	if !e.st.Restoring() {
		t.Fatal("a restored store is not restoring")
	}
	if st, err := e.st.Stats(context.Background()); err != nil || !st.Restoring || st.RestoredAt.IsZero() {
		t.Fatalf("status %+v, %v", st, err)
	}
	_, addr := e.serveStream(StreamConfig{})
	c := e.open(addr, cell1, openOpts{})
	c.hello(op.Fence{})
	if f := c.expect(gwapi.TypeRefused); f.Reason != gwapi.ReasonRestoring {
		t.Fatalf("refused %+v, want restoring", f)
	}
	logs := &lockedBuf{}
	f := newEnvdFixture(t, e, envdSetup{log: slog.New(slog.NewJSONHandler(logs, nil))})
	f.syncOK(t, e.syncRequest(nil, nil))
	if e.st.Restoring() {
		t.Fatal("the store is restoring after an accepted sync")
	}
	if !strings.Contains(logs.String(), `"msg":"queue_restored"`) || !strings.Contains(logs.String(), `"oldEpoch"`) {
		t.Fatalf("no queue_restored line: %s", logs.String())
	}
	if st, _ := e.st.Stats(context.Background()); st.Restoring {
		t.Fatal("status still restoring")
	}
	e.join(addr, cell1, "pod-b")
}

func (f *envdFixture) syncOK(t *testing.T, req gwapi.SyncRequest) {
	t.Helper()
	code, body := f.post(t, gwapi.SyncPath, req)
	decodeSync(t, code, body)
}

func TestRestoredStoreStaysRestoringAcrossRestart(t *testing.T) {
	f := newFixture(t)
	f.enqueue(1, cell1)
	dir := t.TempDir()
	name, _, err := f.s.Backup(context.Background(), dir, f.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := openRestored(t, filepath.Join(dir, name), f.clk.Now, nil)
	first := r.Epoch()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(context.Background(), r.path, nil, f.clk.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if !again.Restoring() || again.Epoch() != first || again.Restores() != 1 {
		t.Fatalf("restoring %v epoch %d (was %d) restores %d", again.Restoring(), again.Epoch(), first, again.Restores())
	}
	if _, ended, err := again.EndRestoring(context.Background()); err != nil || !ended {
		t.Fatalf("end: %v, %v", ended, err)
	}
	if _, ended, _ := again.EndRestoring(context.Background()); ended {
		t.Fatal("the restoring state ended twice")
	}
}

func TestRestoredStoreNewStoreID(t *testing.T) {
	f := newFixture(t)
	f.enqueue(1, cell1)
	ctx := context.Background()
	l, err := f.s.Claim(ctx, cell1, "pod-a")
	if err != nil || l == nil {
		t.Fatalf("claim: %v, %v", l, err)
	}
	dir := t.TempDir()
	name, _, err := f.s.Backup(ctx, dir, f.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	liveID := f.s.storeID
	f.reopen()
	if f.s.storeID != liveID {
		t.Fatal("a live store changed its store_id at open")
	}
	if _, ok := f.s.parseLease(cell1, l.ID); !ok {
		t.Fatal("a lease of the live store does not parse")
	}
	r := openRestored(t, filepath.Join(dir, name), f.clk.Now, slog.New(slog.NewJSONHandler(f.logs, nil)))
	if r.storeID == liveID || r.storeID == "" {
		t.Fatalf("store_id %q after restore, live %q", r.storeID, liveID)
	}
	if _, ok := r.parseLease(cell1, l.ID); ok {
		t.Fatal("a lease of the copy parses")
	}
	if !strings.Contains(f.logs.String(), "lease_other_store") {
		t.Fatalf("no lease_other_store line: %s", f.logs.String())
	}
	if _, ok := metaOf(t, r.path, "backup_of"); ok {
		t.Fatal("the restored store keeps meta backup_of")
	}
}

func TestRestoredOverlayReapplied(t *testing.T) {
	e := newGwEnv(t)
	o := newOperator(t)
	restoreEnv(t, e)
	_, addr := e.serveStream(StreamConfig{})
	logs := &lockedBuf{}
	f := newEnvdFixture(t, e, envdSetup{log: slog.New(slog.NewJSONHandler(logs, nil))}, WithOperatorKeys(o.keys()), WithEnv("dev"))
	// The copy lacks this entry.
	req := e.syncRequest(nil, nil)
	req.Revocations = []json.RawMessage{o.entry(t, cell1, rev(1, 1))}
	c := e.open(addr, cell1, openOpts{})
	c.hello(op.Fence{})
	if fr := c.expect(gwapi.TypeRefused); fr.Reason != gwapi.ReasonRestoring {
		t.Fatalf("hello before the sync: %+v", fr)
	}
	f.syncOK(t, req)
	if !overlaid(t, e.st, cell1) {
		t.Fatal("the entry of the sync is not in the overlay")
	}
	c = e.open(addr, cell1, openOpts{})
	if fr := c.expect(gwapi.TypeRefused); fr.Reason != gwapi.ReasonCellRevoked {
		t.Fatalf("hello after the sync: %+v, want cell_revoked", fr)
	}
	if !strings.Contains(logs.String(), `"revocations":1`) {
		t.Fatalf("queue_restored does not count the revocation: %s", logs.String())
	}
}

func TestLiveStoreNotRestoring(t *testing.T) {
	e := newGwEnv(t)
	if e.st.Restoring() || e.st.Restores() != 0 {
		t.Fatal("a live store is restoring")
	}
	if _, ended, err := e.st.EndRestoring(context.Background()); err != nil || ended {
		t.Fatalf("end on a live store: %v, %v", ended, err)
	}
	_, addr := e.serveStream(StreamConfig{})
	e.join(addr, cell1, "pod-a")
	if st, _ := e.st.Stats(context.Background()); st.Restoring || !st.RestoredAt.IsZero() {
		t.Fatalf("status %+v", st)
	}
}

func TestQueueRestoreMetrics(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	name, _, err := f.s.Backup(context.Background(), dir, f.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := openRestored(t, filepath.Join(dir, name), f.clk.Now, nil)
	collect := func(st *Store) map[string]int64 {
		reader := metric.NewManualReader()
		mp := metric.NewMeterProvider(metric.WithReader(reader))
		defer func() { _ = mp.Shutdown(context.Background()) }()
		if err := RegisterGauges(mp.Meter("test"), st, nil); err != nil {
			t.Fatal(err)
		}
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatal(err)
		}
		got := map[string]int64{}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				switch d := m.Data.(type) {
				case metricdata.Gauge[int64]:
					got[m.Name] = d.DataPoints[0].Value
				case metricdata.Sum[int64]:
					got[m.Name] = d.DataPoints[0].Value
				}
			}
		}
		return got
	}
	got := collect(r)
	if got["cellgw.queue.epoch"] != int64(r.Epoch()) || got["cellgw.queue.restores"] != 1 || got["cellgw.queue.restoring"] != 1 {
		t.Fatalf("metrics %v, epoch %d", got, r.Epoch())
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(context.Background(), r.path, nil, f.clk.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = again.Close() })
	if got := collect(again); got["cellgw.queue.restoring"] != 1 || got["cellgw.queue.restores"] != 1 {
		t.Fatalf("metrics after the restart %v", got)
	}
	if _, ended, err := again.EndRestoring(context.Background()); err != nil || !ended {
		t.Fatalf("end restoring: %v %v", ended, err)
	}
	if got := collect(again); got["cellgw.queue.restoring"] != 0 || got["cellgw.queue.restores"] != 1 {
		t.Fatalf("metrics after the sync %v", got)
	}
}

func TestAdminBackup(t *testing.T) {
	f := newFixture(t)
	h := NewAdminHandler(f.s, nil)
	do := func(method, path string) (int, string) {
		rec := newRecorder()
		h.ServeHTTP(rec, httpRequest(method, path))
		return rec.Code, rec.Body.String()
	}
	if code, body := do(http.MethodPost, "/backup"); code != http.StatusOK || !strings.Contains(body, StoreFileName+BackupPrefix) {
		t.Fatalf("backup: %d %s", code, body)
	}
	if code, body := do(http.MethodGet, "/backups"); code != http.StatusOK || !strings.Contains(body, StoreFileName+BackupPrefix) {
		t.Fatalf("backups: %d %s", code, body)
	}
	old := freeBytes
	t.Cleanup(func() { freeBytes = old })
	freeBytes = func(string) (uint64, error) { return 0, nil }
	if code, body := do(http.MethodPost, "/backup"); code != http.StatusInsufficientStorage || !strings.Contains(body, `"reason":"no_space"`) {
		t.Fatalf("no space: %d %s", code, body)
	}
}

func newRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }

func httpRequest(method, path string) *http.Request { return httptest.NewRequest(method, path, nil) }

func TestBackupKeepsTheNewCopyWhenTheClockStepsBack(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	for range 3 {
		f.clk.Advance(time.Hour)
		if _, _, err := f.s.Backup(context.Background(), dir, f.clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	name, _, err := f.s.Backup(context.Background(), dir, f.clk.Now().Add(-48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
		t.Fatalf("the new backup is gone: %v", err)
	}
}

func TestBackupsInOneInstantKeepDistinctNames(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	seen := map[string]bool{}
	for range 3 {
		name, _, err := f.s.Backup(context.Background(), dir, f.clk.Now())
		if err != nil || seen[name] {
			t.Fatalf("%q, %v", name, err)
		}
		seen[name] = true
	}
	if list, _ := Backups(dir); len(list) != 3 {
		t.Fatalf("%v", list)
	}
}

func TestBackupPrunesStaleCopiesInProgress(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	stale := filepath.Join(dir, StoreFileName+vacuumInfix+"old")
	fresh := filepath.Join(dir, StoreFileName+vacuumInfix+"new")
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	if err := os.Chtimes(stale, now.Add(-2*time.Hour), now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	name, _, err := f.s.Backup(context.Background(), dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("the stale copy stays: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("a recent copy was removed: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %v, %v", fi, err)
	}
}

func TestCheckBackupRunsQuickCheck(t *testing.T) {
	f := newFixture(t)
	for i := 1; i <= 20; i++ {
		f.enqueue(i, cell1)
	}
	dir := t.TempDir()
	name, _, err := f.s.Backup(context.Background(), dir, f.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := CheckBackup(context.Background(), path); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Damage the last page, where a queue row lives.
	junk := make([]byte, 2048)
	for i := range junk {
		junk[i] = 0xff
	}
	if _, err := file.WriteAt(junk, fi.Size()-int64(len(junk))); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	if err := CheckBackup(context.Background(), path); err == nil {
		t.Fatal("a damaged copy passes the check")
	}
}

func TestRestoringGateComesAfterTheCellChecks(t *testing.T) {
	e := newGwEnv(t)
	o := newOperator(t)
	restoreEnv(t, e)
	e.revoke(o, cell1)
	_, addr := e.serveStream(StreamConfig{})
	if f := e.open(addr, cell1, openOpts{}).expect(gwapi.TypeRefused); f.Reason != gwapi.ReasonCellRevoked {
		t.Fatalf("revoked cell: %+v", f)
	}
	if f := e.open(addr, "dev-cell-9", openOpts{}).expect(gwapi.TypeRefused); f.Reason != gwapi.ReasonCellUnknown {
		t.Fatalf("unknown cell: %+v", f)
	}
}

func TestRefusedSyncLeavesTheStoreRestoring(t *testing.T) {
	e := newGwEnv(t)
	restoreEnv(t, e)
	f := newEnvdFixture(t, e, envdSetup{})
	req := e.syncRequest(nil, nil)
	req.SpecEnvelope = []byte(`{"payload":"x"}`)
	if code, _ := f.post(t, gwapi.SyncPath, req); code == http.StatusOK {
		t.Fatal("a bad sync was accepted")
	}
	if !e.st.Restoring() {
		t.Fatal("a refused sync ended the restoring state")
	}
}
