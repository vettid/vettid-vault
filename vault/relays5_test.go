package vault

import (
	"testing"
	"time"
)

// The answer to a duplicate relay.address.update (rule U) is limited to one
// an hour, for a device as for a connection (§7.2's near-end limit; lead's
// ruling, GC #20657).
func TestRuleUDuplicateAnswerHourlyForADevice(t *testing.T) {
	fx := newRotFx(t)
	issued := func() int {
		n := 0
		fx.do(func(m *Manager) {
			for _, it := range m.st.Issued {
				if it.PeerID == "dev1" && it.Kind == TokStanding {
					n++ // the registry keeps every token issued, whatever the outbox did
				}
			}
		})
		return n
	}
	before := issued()
	fx.do(func(m *Manager) { m.ruleUDuplicate(m.peer("dev1"), m.now()) })
	first := issued()
	if first == before {
		t.Fatal("setup: the first duplicate was not answered")
	}
	fx.do(func(m *Manager) { m.ruleUDuplicate(m.peer("dev1"), m.now().Add(30*time.Minute)) })
	if issued() != first {
		t.Fatal("a device's second answer inside the hour was not limited")
	}
	fx.do(func(m *Manager) { m.ruleUDuplicate(m.peer("dev1"), m.now().Add(RenewEvery+time.Minute)) })
	if issued() == first {
		t.Fatal("no answer once the hour had passed")
	}
}
