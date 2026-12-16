package vault

import (
	"context"
	"testing"
)

// ownerFetchRefusal is dispatch's rule for an answer given after its request (an attachment's fetch, a blob call):
// a vault that lost its credential's holder answers credential_required; a recovering device is refused what
// recovery does not allow, and not gated by the owner check; any other device by the owner check.
func TestOwnerFetchRefusal(t *testing.T) {
	f := newOCFixture(t)
	p := f.app.peer
	judge := func() string {
		f.m.mu.Lock()
		defer f.m.mu.Unlock()
		return f.m.ownerFetchRefusal(p, "message.attachment.get")
	}
	judgeAs := func(typ string) string {
		f.m.mu.Lock()
		defer f.m.mu.Unlock()
		return f.m.ownerFetchRefusal(p, typ)
	}
	if c := judge(); c != "" {
		t.Fatalf("an open vault refused the fetch: %q", c)
	}
	f.pastDeadline()
	if c := judge(); c != "owner_check_required" {
		t.Fatalf("past the deadline: %q", c)
	}
	// A recovering device: not gated by the owner check, only by recovery's list.
	p.Recovering = true
	if c := judgeAs("vault.status"); c != "" {
		t.Fatalf("a recovering device's allowed request: %q", c)
	}
	if c := judgeAs("message.attachment.get"); c != "forbidden" {
		t.Fatalf("a recovering device's fetch: %q, want forbidden", c)
	}
	p.Recovering = false
	// The credential's holder gone meanwhile (the credential stays): credential_required, before the owner check,
	// with the no_holder body dispatch gives it.
	f.oc.noHolder = true
	if c := judge(); c != "credential_required" {
		t.Fatalf("a vault whose holder is gone: %q, want credential_required", c)
	}
	f.m.mu.Lock()
	body := string(f.m.refusalBody("credential_required"))
	f.m.mu.Unlock()
	if body != `{"reason":"no_holder"}` {
		t.Fatalf("credential_required without a holder carries %q, want no_holder", body)
	}
	// The exemption is a recovering device's only: another device asking a type recovery allows is refused too.
	if c := judgeAs("vault.status"); c != "credential_required" {
		t.Fatalf("a device not recovering, holder gone, a type recovery allows: %q, want credential_required", c)
	}
	// A recovering device is let through by its recovery's list only with a credential.
	p.Recovering = true
	if c := judgeAs("vault.status"); c != "" {
		t.Fatalf("a recovering device's allowed request, holder gone: %q", c)
	}
	if c := judgeAs("message.attachment.get"); c != "credential_required" {
		t.Fatalf("a recovering device's request recovery does not allow, holder gone: %q, want credential_required (dispatch's)", c)
	}
	f.oc.noHolder, f.oc.noCred = false, true
	if c := judgeAs("vault.status"); c != "credential_required" {
		t.Fatalf("a recovering device, no credential at all: %q, want credential_required", c)
	}
	p.Recovering = false
	// No credential at all: credential_required with no body (enrollment's).
	if c := judge(); c != "credential_required" {
		t.Fatalf("a vault without a credential: %q, want credential_required", c)
	}
	f.m.mu.Lock()
	body = string(f.m.refusalBody("credential_required"))
	f.m.mu.Unlock()
	if body != "" {
		t.Fatalf("credential_required without any credential carries %q, want no body", body)
	}
}

// The held counts go with a gate that clears without a passed check (the credential gone, so the owner check no
// longer runs): the tick resets them, as a passed check does.
func TestAGateThatClearsDropsItsCounts(t *testing.T) {
	f := newOCFixture(t)
	f.pastDeadline()
	_ = f.m.ProcessBatch(context.Background(), &fakeCollector{}, nil)
	f.m.mu.Lock()
	f.m.st.OwnerCheck.Waiting = HeldCounts{Messages: 3}
	gate := f.m.st.OwnerCheck.Gate
	f.m.mu.Unlock()
	if gate == "" {
		t.Fatal("setup: not gated past the deadline")
	}
	f.oc.noCred = true
	_ = f.m.ProcessBatch(context.Background(), &fakeCollector{}, nil)
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	if rec := f.m.st.OwnerCheck; rec.Gate != "" || rec.Waiting != (HeldCounts{}) {
		t.Fatalf("after the gate cleared: gate %q, waiting %+v", rec.Gate, rec.Waiting)
	}
}
