//go:build e2e

package e2e

import (
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

// m10Approval is one signed set and the approvals that mgmtd attaches to it. A refused case serves the set with --force, which models a
// compromised mgmtd, so that the cell alone decides. An applied case takes the checked path: the approval serves the set.
type m10Approval struct {
	name string
	kind string
	// author is the author of the set. It defaults to gate-m10.
	author string
	// approvals lists the approvers in the order in which they approve. noCheck attaches the signature with no check of mgmtd.
	approvals []m10Approver
	// reason and detail are the expected refusal. An empty reason means the cell applies the set.
	reason, detail string
}

type m10Approver struct {
	id      string
	noCheck bool
}

// TestM10ApprovalRules runs each rule of the approval policy against dev-cell-1. A set that celld refuses must leave the root and each
// component as they were. Gate checks 1, 2 and 4.
func TestM10ApprovalRules(t *testing.T) {
	m10Need(t)
	const target = "dev-cell-1"
	m10RestoreTarget(t, target)
	t.Cleanup(func() { m8DeleteProbeObjects(t, target) })

	cases := []m10Approval{
		{name: "mgmtd_only_platform", kind: "platform", reason: op.ReasonApprovalMissing, detail: "none"},
		{name: "mgmtd_only_app", kind: "app", reason: op.ReasonApprovalMissing, detail: "none"},
		{name: "self", kind: "platform", author: "approver-a", approvals: []m10Approver{{"approver-a", true}}, reason: op.ReasonApprovalMissing, detail: "self"},
		{name: "wrong_role", kind: "platform", approvals: []m10Approver{{"approver-c", false}}, reason: op.ReasonApprovalMissing, detail: "role"},
		{name: "app_only_app_approver", kind: "app", approvals: []m10Approver{{"approver-c", false}}},
		{name: "platform_approver", kind: "platform", approvals: []m10Approver{{"approver-b", false}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { m10RunApproval(t, target, c) })
	}
	// The approval of one set, attached to the next set of the same author, counts for nothing: the signature covers the other payload.
	t.Run("changed_item", func(t *testing.T) {
		m8WaitNoOpen(t, target)
		first := m10Change(t, target, "app")
		firstRes := m10Sign(t, target, first, m10Author, false)
		sig := m10Signature(t, target, "approver-b", firstRes)
		second := m10Change(t, target, "app")
		secondRes := m10Sign(t, target, second, m10Author, false)
		before := m8Snapshot(t, target)
		m10Approve(t, target, "approver-b", sig, true)
		served := m10Serve(t, target, true, nil)
		m10WantRefusal(t, m10Result(t, target, served.OpID), op.ReasonApprovalMissing, "signature")
		m8RequireSame(t, before, m8Snapshot(t, target))
		if secondRes.RootDigest == firstRes.RootDigest {
			t.Errorf("the two sets have the same root %s, so the test proves nothing", secondRes.RootDigest)
		}
	})
	// A key that no directory holds signs the set. mgmtd would refuse the approval, so the test attaches it with no check.
	t.Run("unknown_approver", func(t *testing.T) {
		m8WaitNoOpen(t, target)
		comps := m10Change(t, target, "app")
		m10Sign(t, target, comps, m10Author, false)
		before := m8Snapshot(t, target)
		id, sig := m10UnknownSignature(t, target)
		m10Approve(t, target, id, sig, true)
		served := m10Serve(t, target, true, nil)
		m10WantRefusal(t, m10Result(t, target, served.OpID), op.ReasonApprovalMissing, "unknown_approver")
		m8RequireSame(t, before, m8Snapshot(t, target))
	})
}

// m10RunApproval signs the change, attaches the approvals and checks what the cell does with the set.
func m10RunApproval(t *testing.T, target string, c m10Approval) {
	t.Helper()
	m8WaitNoOpen(t, target)
	author := c.author
	if author == "" {
		author = m10Author
	}
	comps := m10Change(t, target, c.kind)
	applied := c.reason == ""
	res := m10Sign(t, target, comps, author, false)
	if applied {
		m10PushRoot(t, target, comps, res)
	}
	before := m8Snapshot(t, target)
	var last string
	for _, a := range c.approvals {
		if a.noCheck {
			p := m10Approve(t, target, a.id, m10Signature(t, target, a.id, res), true)
			if p.Served {
				t.Fatalf("mgmtd served the set after the unchecked approval of %s", a.id)
			}
			continue
		}
		p := m10ApproveAs(t, target, a.id, res)
		last = p.OpID
		if applied && !p.Served {
			t.Fatalf("the approval of %s did not serve the set: waiting %q", a.id, p.Waiting)
		}
		if applied {
			m10Cosign(t, target)
		}
	}
	if applied {
		tb := m8Wait(t, target, last, m8SetWait)
		m8WantResult(t, tb.Result, op.OutcomeApplied, "", "*")
		return
	}
	served := m10Serve(t, target, true, nil)
	m10WantRefusal(t, m10Result(t, target, served.OpID), c.reason, c.detail)
	m8RequireSame(t, before, m8Snapshot(t, target))
}

// TestM10ApprovalRefusedAlert proves that the rule "Approval refused" fires on a refusal counter and clears when its window has passed.
func TestM10ApprovalRefusedAlert(t *testing.T) {
	creds := m15RequireGrafana(t)
	const slack = 3 * time.Minute
	counter := func(v string) []m15Synth {
		return []m15Synth{{Instrument: "bundle.approval.checks", Value: 1,
			Resource: map[string]string{"k8s.cluster.name": v}, Attrs: map[string]string{"outcome": "refused"}}}
	}
	m10AlertProof(t, creds, "Approval refused", "k8s_cluster_name", counter, counter, slack, 5*time.Minute+slack)
}
