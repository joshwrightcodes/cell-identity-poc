package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/gwapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
)

// directoryOf returns an approvers value, a chain of one envelope, of about pad bytes of payload.
func directoryOf(tag string, pad int) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`[{"payloadType":"x","payload":"%s%s","signatures":[]}]`, tag, strings.Repeat("a", pad)))
}

// syncAt applies a spec and a record for each cell at revision 1,n with the approvers value.
func (e *gwEnv) syncAt(n uint64, approvers json.RawMessage) map[string]json.RawMessage {
	e.t.Helper()
	return e.syncWith(n, approvers, nil)
}

// syncWith is syncAt with the keySets value of each record.
func (e *gwEnv) syncWith(n uint64, approvers json.RawMessage, keySets []json.RawMessage) map[string]json.RawMessage {
	e.t.Helper()
	b := bundle{records: map[string]json.RawMessage{}}
	sp := spec.Spec{Env: e.g.env, Revision: rev(1, n), Retired: []spec.Retired{}}
	for _, name := range []string{cell1, cell2} {
		c := record.Cell{Name: name, Env: e.g.env, Issuer: "https://" + name + ".example", JWKS: e.g.jwks,
			Subjects: []record.Subject{{Namespace: testNS, ServiceAccount: testSA}}, Epoch: 1, Counter: n, Approvers: approvers, KeySets: keySets}
		env, err := record.Sign(c, e.g.priv)
		if err != nil {
			e.t.Fatal(err)
		}
		_, payload, err := record.VerifyWithPayload(env, e.g.keys())
		if err != nil {
			e.t.Fatal(err)
		}
		b.records[name] = env
		sp.Cells = append(sp.Cells, spec.Entry{Name: name, Revision: rev(1, n), RecordSHA256: spec.RecordDigest(payload)})
	}
	env, err := spec.Sign(sp, e.g.priv)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.ApplySync(context.Background(), env, b.records, e.g.keys()); err != nil {
		e.t.Fatal(err)
	}
	return b.records
}

// next reads the next frame that is not a work frame.
func (c *cstream) next() gwapi.Frame {
	c.t.Helper()
	for {
		f, err := c.recv(frameWait)
		if err != nil {
			c.t.Fatal(err)
		}
		if f.Type != gwapi.TypeWork {
			return f
		}
	}
}

// quiet fails when a record frame arrives within d.
func (c *cstream) quiet(d time.Duration) {
	c.t.Helper()
	deadline := time.After(d)
	for {
		select {
		case fr := <-c.frames:
			if fr.err != nil {
				c.t.Fatalf("stream error: %v", fr.err)
			}
			if fr.f.Type == gwapi.TypeRecord {
				c.t.Fatalf("unexpected record frame")
			}
		case <-deadline:
			return
		}
	}
}

func TestStreamSendsRecordAfterWelcome(t *testing.T) {
	e := newGwEnv(t)
	recs := e.syncAt(2, directoryOf("d1", 10))
	_, addr := e.serveStream(StreamConfig{})
	e.enqueue(1, cell1)
	c := e.open(addr, cell1, openOpts{pod: "uid-a"})
	c.hello(opFence())
	c.expect(gwapi.TypeWelcome)
	// The tick is 1 s away, so only the send after welcome meets this wait.
	f, err := c.recv(pollEvery / 2)
	if err != nil || f.Type != gwapi.TypeRecord || !bytesEqualCompact(t, f.Envelope, recs[cell1]) {
		t.Fatalf("the frame after welcome: %+v, %v", f, err)
	}
	c.send(gwapi.Frame{Type: gwapi.TypeClaim})
	if f := c.next(); f.Type != gwapi.TypeLease {
		t.Fatalf("after the record: %+v", f)
	}
}

func TestStreamResendsRecordOnRise(t *testing.T) {
	e := newGwEnv(t)
	e.syncAt(2, directoryOf("d1", 10))
	_, addr := e.serveStream(StreamConfig{})
	c := e.open(addr, cell1, openOpts{pod: "uid-a"})
	c.hello(opFence())
	c.expect(gwapi.TypeWelcome)
	c.expect(gwapi.TypeRecord)

	// A rise with no claim arrives on the tick.
	recs := e.syncAt(3, directoryOf("d2", 10))
	f, err := c.recv(2*pollEvery + time.Second)
	if err != nil || f.Type != gwapi.TypeRecord || !bytesEqualCompact(t, f.Envelope, recs[cell1]) {
		t.Fatalf("tick resend: %+v, %v", f, err)
	}

	// A rise before a claim arrives before the lease, with no wait for the tick.
	e.enqueue(1, cell1)
	recs = e.syncAt(4, directoryOf("d3", 10))
	c.send(gwapi.Frame{Type: gwapi.TypeClaim})
	f = c.next()
	if f.Type != gwapi.TypeRecord || !bytesEqualCompact(t, f.Envelope, recs[cell1]) {
		t.Fatalf("the frame before the lease: %+v", f)
	}
	if f := c.next(); f.Type != gwapi.TypeLease {
		t.Fatalf("after the record: %+v", f)
	}
}

func TestStreamNoResendWhenSame(t *testing.T) {
	e := newGwEnv(t)
	e.syncAt(2, directoryOf("d1", 10))
	_, addr := e.serveStream(StreamConfig{})
	c := e.open(addr, cell1, openOpts{pod: "uid-a"})
	c.hello(opFence())
	c.expect(gwapi.TypeWelcome)
	c.expect(gwapi.TypeRecord)
	c.quiet(2*pollEvery + 500*time.Millisecond)
	e.enqueue(1, cell1)
	c.send(gwapi.Frame{Type: gwapi.TypeClaim})
	if f := c.next(); f.Type != gwapi.TypeLease {
		t.Fatalf("a claim answered with %+v", f)
	}
}

func TestStreamNoRecordFrameWithoutApprovers(t *testing.T) {
	for name, approvers := range map[string]json.RawMessage{"absent": nil, "null": json.RawMessage("null")} {
		t.Run(name, func(t *testing.T) {
			e := newGwEnv(t)
			e.syncAt(2, approvers)
			_, addr := e.serveStream(StreamConfig{})
			c := e.open(addr, cell1, openOpts{pod: "uid-a"})
			c.hello(opFence())
			c.expect(gwapi.TypeWelcome)
			c.send(gwapi.Frame{Type: gwapi.TypeClaim})
			c.expect(gwapi.TypeNone)
			c.quiet(pollEvery + 500*time.Millisecond)
		})
	}
}

// sizedDirectory returns approvers that make the record envelope of the test cells about target
// bytes long.
func sizedDirectory(t *testing.T, e *gwEnv, target int) json.RawMessage {
	t.Helper()
	probe := e.syncAt(2, directoryOf("p", 0))
	base := len(probe[cell1])
	return directoryOf("s", (target-base)*3/4)
}

func TestRecordFrameFitsFrameLimit(t *testing.T) {
	e := newGwEnv(t)
	// The M10 record limit of mgmtd is 48 KiB.
	recs := e.syncAt(3, sizedDirectory(t, e, 48<<10-16))
	if n := len(recs[cell1]); n < 47<<10 || n > 48<<10 {
		t.Fatalf("test record has %d bytes", n)
	}
	_, addr := e.serveStream(StreamConfig{})
	c := e.open(addr, cell1, openOpts{pod: "uid-a"})
	c.hello(opFence())
	c.expect(gwapi.TypeWelcome)
	f := c.expect(gwapi.TypeRecord)
	if !bytesEqualCompact(t, f.Envelope, recs[cell1]) {
		t.Fatal("the record frame carries another envelope")
	}
}

func TestRecordFrameSkippedAtFrameLimit(t *testing.T) {
	e := newGwEnv(t)
	// A record of 30 bytes below MaxRecordBytes is stored, but its frame passes MaxFrame.
	recs := e.syncAt(3, sizedDirectory(t, e, MaxRecordBytes-5))
	if n := len(recs[cell1]); n <= MaxRecordBytes-30 || n > MaxRecordBytes {
		t.Fatalf("test record has %d bytes", n)
	}
	_, addr := e.serveStream(StreamConfig{})
	c := e.open(addr, cell1, openOpts{pod: "uid-a"})
	c.hello(opFence())
	c.expect(gwapi.TypeWelcome)
	c.send(gwapi.Frame{Type: gwapi.TypePing})
	c.expect(gwapi.TypePong)
	c.quiet(pollEvery + 500*time.Millisecond)
	c.quiet(pollEvery)
	if n := strings.Count(e.logs.String(), "record_frame_skipped"); n != 1 {
		t.Fatalf("%d record_frame_skipped log lines, want 1", n)
	}
}

func opFence() op.Fence { return op.Fence{} }

func bytesEqualCompact(t *testing.T, a, b []byte) bool {
	t.Helper()
	return bytes.Equal(compact(t, a), compact(t, b))
}

// A record change that lands between the revocation check and the claim reaches celld before the lease.
func TestStreamRecordChangeDuringClaim(t *testing.T) {
	e := newGwEnv(t)
	e.syncAt(2, directoryOf("d1", 10))
	h, addr := e.serveStream(StreamConfig{})
	c := e.open(addr, cell1, openOpts{pod: "uid-a"})
	c.hello(opFence())
	c.expect(gwapi.TypeWelcome)
	c.expect(gwapi.TypeRecord)
	e.enqueue(1, cell1)
	var once sync.Once
	var recs map[string]json.RawMessage
	h.beforeClaim = func() { once.Do(func() { recs = e.syncAt(3, directoryOf("d2", 10)) }) }
	c.send(gwapi.Frame{Type: gwapi.TypeClaim})
	f := c.next()
	if f.Type != gwapi.TypeRecord || !bytesEqualCompact(t, f.Envelope, recs[cell1]) {
		t.Fatalf("first frame after a claim that raced a record change: %s", f.Type)
	}
	if f := c.next(); f.Type != gwapi.TypeLease {
		t.Fatalf("after the record: %s", f.Type)
	}
}

// After a key reset the store takes records from revision 1,1 again. An open stream sends the new
// record although its revision is below the one sent before.
func TestStreamResendsRecordAfterKeyReset(t *testing.T) {
	e := newGwEnv(t)
	e.syncAt(5, directoryOf("d1", 10))
	_, addr := e.serveStream(StreamConfig{})
	c := e.open(addr, cell1, openOpts{pod: "uid-a"})
	c.hello(opFence())
	c.expect(gwapi.TypeWelcome)
	c.expect(gwapi.TypeRecord)
	g2 := newSigner(t)
	g2.jwks = e.g.jwks
	e.g = g2
	recs := e.syncAt(1, directoryOf("d2", 10))
	f, err := c.recv(2*pollEvery + time.Second)
	if err != nil || f.Type != gwapi.TypeRecord || !bytesEqualCompact(t, f.Envelope, recs[cell1]) {
		t.Fatalf("resend after a key reset: %+v, %v", f, err)
	}
}
