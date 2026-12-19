package vault

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// durableReqFeature counts test.req, a durable (not ephemeral) request from
// the app.
type durableReqFeature struct {
	recSink
	mu sync.Mutex
	n  int
}

func (f *durableReqFeature) Name() string { return "durable-req" }
func (f *durableReqFeature) Types() []TypeSpec {
	return []TypeSpec{{Type: "test.req", From: []string{KindApp}}}
}
func (f *durableReqFeature) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return nil, nil
}

// sealExp deposits a message of type typ from the app in mailbox mb, with
// ts now and exp, at the vault's clock.
func (fx *liveFx) sealExp(mb, typ, body string, exp time.Time) {
	fx.t.Helper()
	id, _ := envelope.NewULID(fx.clk)
	raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: fx.clk, Exp: exp, Body: []byte(body), Features: []string{handshake.CapConfirm}})
	if err != nil {
		fx.t.Fatal(err)
	}
	fx.depositCopy(mb, raw)
}

// Only an ephemeral message held for its order (a relay-key rotation's
// collector) has its exp judged at its collect's start (GC #30845). A held
// durable request collected before its exp but handled after it is
// refused as expired and never applies, as one handled as collected after
// its exp (a request still unhandled at its exp never applies, §11.14.9);
// a held keep-alive in the same position is taken.
func TestOnlyAHeldEphemeralMessagesExpIsJudgedAtItsCollect(t *testing.T) {
	fx := newLiveFx(t)
	req := &durableReqFeature{}
	fx.do(func(m *Manager) { m.addFeature(req) })
	exp := fx.clk.Add(30 * time.Second)
	fx.sealExp(fx.cur, "test.req", `{}`, exp)
	fx.keepaliveExp(fx.cur, exp)
	fx.run(3*time.Minute, 5*time.Second, false) // held about 90 s: handled after exp
	req.mu.Lock()
	n := req.n
	req.mu.Unlock()
	if n != 0 {
		t.Fatalf("a held durable request handled after its exp was handled %d times", n)
	}
	if _, handled := fx.live.state(); handled != 1 {
		t.Fatalf("a held keep-alive collected before its exp: %d handled, want 1", handled)
	}
	if stale := fx.staleAudits(); stale != 1 {
		t.Fatalf("%d stale_or_future audits, want the request's", stale)
	}
}

// A held vault.lock collected before its exp but handled after it is
// refused as expired: the vault stays unlocked (§11.14.9).
func TestAHeldVaultLockPastItsExpIsNotCarriedOut(t *testing.T) {
	fx := newLiveFx(t)
	fx.sealExp(fx.cur, "vault.lock", `{}`, fx.clk.Add(30*time.Second))
	end := fx.clk.Add(3 * time.Minute)
	for fx.clk.Before(end) {
		if _, err := fx.m.Step(context.Background()); err != nil || fx.m.Locked() {
			t.Fatalf("a held vault.lock handled after its exp was carried out (step: %v)", err)
		}
		fx.setClk(fx.clk.Add(5 * time.Second))
	}
	if stale := fx.staleAudits(); stale != 1 {
		t.Fatalf("%d stale_or_future audits, want the lock's", stale)
	}
}

// staleAudits counts the vault's stale_or_future audits.
func (fx *liveFx) staleAudits() int {
	n := 0
	fx.do(func(m *Manager) {
		for _, a := range m.st.Audit {
			if a.Event == "stale_or_future" {
				n++
			}
		}
	})
	return n
}

// The same vault.lock, not held (no rotation: a lone collector), handled
// before its exp, is carried out: the test's message is a valid lock.
func TestAVaultLockHandledInTimeIsCarriedOut(t *testing.T) {
	fx := newRotFx(t)
	lf := &liveFx{rotFx: fx, cur: fx.mailbox(), live: &liveFeature{}}
	lf.sealExp(lf.cur, "vault.lock", `{}`, fx.clk.Add(30*time.Second))
	if _, err := fx.m.Step(context.Background()); err != nil && !fx.m.Locked() {
		t.Fatal(err)
	}
	if !fx.m.Locked() {
		t.Fatal("setup: a vault.lock handled in time was not carried out")
	}
}
