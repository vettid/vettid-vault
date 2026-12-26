package vault

import (
	"strings"
	"testing"
	"time"
)

// §7.5: a contact's replay marks (each answered hs.init's, kept 16 days
// and 5 minutes) are in its reservation up to reserveMarks; past it they
// are content, at content's door, so that a contact rekeying over and
// over never grows content without end (round 6, A1): its answer is
// refused once neither the reservation nor its quarter holds it.
func TestStateRekeyMarksBounded(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	checkEveryWrite(t)
	q := f.m(1)
	q.mu.Lock()
	q.opt.StateLimit = q.acctUsed(AcctContent) + 200<<10 // a quarter past the reservation, so marks reach content
	q.mu.Unlock()
	refused, marks := false, 0
	for i := 0; i < 800 && !refused; i++ {
		f.advance(time.Minute)
		f.rekey(0)
		if f.deliver(0, 1, kHSInit) == 0 {
			t.Fatalf("rekey %d: no hs.init", i)
		}
		f.settle() // the answer, hs.fin and the confirmation
		q.mu.Lock()
		for _, ev := range auditEvents(q) {
			if ev == "rekey_not_taken" {
				refused = true
			}
		}
		marks = 0
		for k := range q.st.SeenInit {
			if strings.HasPrefix(k, f.p(1).ID+"|") {
				marks++
			}
		}
		q.mu.Unlock()
	}
	if !refused {
		t.Fatalf("800 rekeys, %d marks kept, none refused", marks)
	}
	q.mu.Lock()
	id := f.p(1).ID
	r, an := q.acct.measured.reserved[id], q.acct.measured.answers[id]
	past := r > q.reserveFor(f.p(1), r-an)
	q.mu.Unlock()
	if !past {
		t.Fatalf("the contact's %d reserved bytes stayed within its reservation: its marks never reached content", r)
	}
	t.Logf("refused after %d marks", marks)
}

// A replay mark's size as stored is within reserveMarkMax.
func TestStateMarkSize(t *testing.T) {
	f := newR29Fx(t)
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	var th1 [32]byte
	for i := range th1 {
		th1[i] = 0xff
	}
	now := time.Date(2026, 12, 26, 23, 59, 59, 999999999, time.FixedZone("", -11*3600-30*60))
	if n := q.markSize(AcctContent, f.p(1).ID, th1, now); n > reserveMarkMax {
		t.Fatalf("a mark takes %d bytes, more than reserveMarkMax %d", n, reserveMarkMax)
	} else {
		t.Logf("a mark takes %d bytes", n)
	}
}
