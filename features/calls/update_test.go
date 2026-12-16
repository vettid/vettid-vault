package calls

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/callwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/suite"
)

// t1 is when the update tests' calls are active (answered at t0 + 1 s).
var t1 = t0.Add(10 * time.Second)

// activeIn is side b with an active form 2 incoming call from conn,
// answered by dev-app; form1 answers it in form 1 instead.
func activeIn(t *testing.T, conn string, form1 bool) (*side, string) {
	t.Helper()
	b := newSide(conn)
	sk, _ := callwire.NewOfferKey()
	ek := sk.Public().Bytes()
	id := newCallID("upd-in")
	featuretest.CallExp(b.f, b.h, t0, t0.Add(OfferTTL), "connection:"+conn, "call.offer", peerOffer2(conn, id, "audio", ek, []int{1}, true, false))
	enc, _, _ := callwire.Answer2(ek, id, inP(conn))
	body := answerBody2P("dev-app", id, enc, 1, []int{1}, make([]byte, 32), inP(conn))
	if form1 {
		body = answerBody("dev-app", id, enc)
	}
	if r := featuretest.Call(b.f, b.h, t0.Add(time.Second), "app", "call.answer", body); !r.OK() {
		t.Fatalf("answer: %q", r.Code)
	}
	if c, _ := b.f.Get(id); c.State != StateActive || c.Form2 == form1 {
		t.Fatalf("not active in its form: %+v", c)
	}
	b.h.Reset()
	return b, id
}

// activeOut is side a with an active form 2 outgoing call to conn, placed by
// dev-app; form1 has the peer answer in form 1.
func activeOut(t *testing.T, conn string, form1 bool) (*side, string) {
	t.Helper()
	a := newSide(conn)
	sk, _ := callwire.NewOfferKey()
	ek := sk.Public().Bytes()
	id := newCallID("upd-out")
	if r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBody2(conn, id, ek, []int{1})); !r.OK() {
		t.Fatalf("start: %q", r.Code)
	}
	enc, _, _ := callwire.Answer2(ek, id, outP(conn))
	body := peerAnswerSigned(conn, id, enc, callwire.AnswerMessage2(id, 1, []int{1}, outP(conn), enc), `,"suite":1,"offered":[1],"confirm":"`+b64(make([]byte, 32))+`"`)
	if form1 {
		body = peerAnswerSigned(conn, id, enc, callwire.ShareMessage(callwire.RoleAnswer, id, "", enc), "")
	}
	featuretest.Call(a.f, a.h, t0.Add(time.Second), "connection:"+conn, "call.answer", body)
	if c, _ := a.f.Get(id); c.State != StateActive || c.Form2 == form1 {
		t.Fatalf("not active in its form: %+v", c)
	}
	a.h.Reset()
	return a, id
}

func updRole(role string) string {
	if role == UpdateAnswer {
		return callwire.RoleUpdateAnswer
	}
	return callwire.RoleUpdateOffer
}

// devUpdate is a device's call.update, update_sig by dev over mu with p;
// extra members are added as given.
func devUpdate(dev, id string, seq int, role, media string, p callwire.Parties, extra string) string {
	sig, _ := callwire.SignShare(featuretest.DeviceKey(dev), callwire.UpdateMessage(updRole(role), id, seq, media, p))
	return `{"call_id":"` + id + `","seq":` + itoa(seq) + `,"role":"` + role + `","media":"` + media + `","sdp":"v=0","update_sig":"` + b64(sig) + `"` + extra + `}`
}

// peerUpd describes a peer vault's call.update.
type peerUpd struct {
	conn, id    string
	seq         int
	role, media string
	exp         time.Time // zero: none
	p           callwire.Parties
	dev         ed25519.PrivateKey // nil: peer-device
	vlt         ed25519.PrivateKey // nil: peerVault(conn)
	signedSeq   int                // non-zero: the signatures are over this seq
}

func (u peerUpd) body() string {
	dev, vlt := u.dev, u.vlt
	if dev == nil {
		dev = featuretest.DeviceKey("peer-device")
	}
	if vlt == nil {
		vlt = peerVault(u.conn)
	}
	seq := u.seq
	if u.signedSeq != 0 {
		seq = u.signedSeq
	}
	m := callwire.UpdateMessage(updRole(u.role), u.id, seq, u.media, u.p)
	devPub := dev.Public().(ed25519.PublicKey)
	ds, _ := callwire.SignShare(dev, m)
	vs, _ := suite.Sign(vlt, callwire.LabelVouch, callwire.VouchMessage(devPub, m))
	s := `{"call_id":"` + u.id + `","seq":` + itoa(u.seq) + `,"role":"` + u.role + `","media":"` + u.media + `","sdp":"v=1"`
	if !u.exp.IsZero() {
		s += `,"exp":"` + envelope.FormatTS(u.exp) + `"`
	}
	return s + `,"device_ik":"` + b64(devPub) + `","device_sig":"` + b64(ds) + `","vault_sig":"` + b64(vs) + `"}`
}

func (s *side) peer(now time.Time, conn, body string) {
	if r := featuretest.Call(s.f, s.h, now, "connection:"+conn, "call.update", body); !r.OK() || r.Body != nil {
		panic("a peer's call.update was answered")
	}
}

func (s *side) upd(t *testing.T, id string) updateState {
	t.Helper()
	c, ok := s.f.Get(id)
	if !ok {
		t.Fatal("no call")
	}
	if c.Upd == nil {
		return updateState{}
	}
	return *c.Upd
}

func (s *side) drops(kind string) int {
	n := 0
	for _, a := range s.h.Activities {
		if a.Kind == kind {
			n++
		}
	}
	return n
}

// The type: a request from the call's devices, a message from connections,
// never from an agent.
func TestUpdateType(t *testing.T) {
	for _, ts := range New(Options{}).Types() {
		if ts.Type != "call.update" {
			continue
		}
		if ts.Request || !ts.DeviceRequest || ts.Ephemeral || !ts.Allows(vault.KindApp) || !ts.Allows(vault.KindDesktop) ||
			!ts.Allows(vault.KindConnection) || ts.Allows(vault.KindAgent) {
			t.Fatalf("%+v", ts)
		}
		return
	}
	t.Fatal("call.update not registered")
}

// A device's offer, accepted: {exp, now} with exp the vault's clock plus
// 30 s; vouched over mu to the call's connection with exp and no now; the
// record keeps its seq, side and exp; the ICE count starts again; the
// call's media in call.list does not change. The peer's answer reaches the
// call's device only, with peer_ik and no exp or now.
func TestUpdateOfferFromDevice(t *testing.T) {
	a, id := activeOut(t, "cB", false)
	a.f.calls[id].ICE = MaxICEPerCall
	r := featuretest.Call(a.f, a.h, t1, "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "video", outP("cB"), ""))
	if !r.OK() {
		t.Fatalf("offer: %q", r.Code)
	}
	exp := t1.Add(UpdateTTL)
	if o := r.Obj(t); mustStr(t, o, "exp") != envelope.FormatTS(exp) || mustStr(t, o, "now") != envelope.FormatTS(t1) || len(o) != 2 {
		t.Fatalf("response %s", r.Body)
	}
	out := a.sent(t, "cB", "call.update")
	o := obj(t, out.Body)
	for k, want := range map[string]string{"call_id": id, "role": "offer", "media": "video", "sdp": "v=0", "exp": envelope.FormatTS(exp)} {
		if got := mustStr(t, o, k); got != want {
			t.Errorf("V↔V %s = %q", k, got)
		}
	}
	if seq, _ := o.Uint("seq", 1, 65535); seq != 1 || o.Has("now") || o.Has("update_sig") || o.Has("peer_ik") || len(o) != 9 {
		t.Fatalf("V↔V body %s", out.Body)
	}
	devIK, _ := o.Base64("device_ik", 32)
	ds, _ := o.Base64("device_sig", 64)
	vs, _ := o.Base64("vault_sig", 64)
	mu := callwire.UpdateMessage(callwire.RoleUpdateOffer, id, 1, "video", outP("cB"))
	if !bytes.Equal(devIK, featuretest.DeviceKey("dev-app").Public().(ed25519.PublicKey)) || callwire.VerifyShare(a.h.IK, devIK, mu, ds, vs) != nil {
		t.Fatal("not vouched over mu")
	}
	c, _ := a.f.Get(id)
	if c.ICE != 0 || c.Upd.Highest != 1 || c.Upd.PriorHighest != 0 || c.Upd.OwnLast != 1 ||
		c.Upd.Open == nil || !c.Upd.Open.Own || c.Upd.Open.Seq != 1 || !c.Upd.Open.Exp.Equal(exp) {
		t.Fatalf("record %+v %+v", c, c.Upd)
	}
	before := c.Media
	a.h.Reset()
	a.peer(t1.Add(2*time.Second), "cB", peerUpd{conn: "cB", id: id, seq: 1, role: UpdateAnswer, media: "video", p: outP("cB")}.body())
	if len(a.h.Sent) != 1 {
		t.Fatalf("sent %+v", a.h.Sent)
	}
	got := a.sent(t, "dev-app", "call.update")
	g := obj(t, got.Body)
	if mustStr(t, g, "role") != "answer" || g.Has("exp") || g.Has("now") || mustStr(t, g, "peer_ik") != b64(peerVault("cB").Public().(ed25519.PublicKey)) ||
		mustStr(t, g, "device_ik") != b64(featuretest.DeviceKey("peer-device").Public().(ed25519.PublicKey)) || len(g) != 9 {
		t.Fatalf("V→D answer %s", got.Body)
	}
	if st := a.upd(t, id); st.Open != nil || st.Highest != 1 || st.OwnLast != 0 {
		t.Fatalf("after the answer %+v", st)
	}
	if c, _ := a.f.Get(id); c.Media != before {
		t.Fatal("an update changed the call's media")
	}
	lst := featuretest.Call(a.f, a.h, t1.Add(3*time.Second), "app", "call.list", `{}`)
	if !strings.Contains(string(lst.Body), `"media":"video"`) {
		t.Fatalf("call.list %s", lst.Body) // the call was placed with video (startBody2), and stays so
	}
}

// A peer's offer reaches the call's device only, with the peer's exp, the
// vault's now and peer_ik; the device's answer is {} and goes to the
// connection without exp.
func TestUpdateOfferFromPeer(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	exp := t1.Add(UpdateTTL)
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "video", exp: exp, p: inP("cA")}.body())
	if len(b.h.Sent) != 1 {
		t.Fatalf("sent %+v", b.h.Sent)
	}
	got := b.sent(t, "dev-app", "call.update")
	g := obj(t, got.Body)
	if mustStr(t, g, "exp") != envelope.FormatTS(exp) || mustStr(t, g, "now") != envelope.FormatTS(t1) || mustStr(t, g, "sdp") != "v=1" ||
		mustStr(t, g, "peer_ik") != b64(peerVault("cA").Public().(ed25519.PublicKey)) || len(g) != 11 {
		t.Fatalf("V→D offer %s", got.Body)
	}
	if st := b.upd(t, id); st.Highest != 1 || st.Open == nil || st.Open.Own || !st.Open.Exp.Equal(exp) {
		t.Fatalf("record %+v", st)
	}
	b.h.Reset()
	r := featuretest.Call(b.f, b.h, t1.Add(5*time.Second), "app", "call.update", devUpdate("dev-app", id, 1, UpdateAnswer, "video", inP("cA"), ""))
	if !r.OK() || string(r.Body) != `{}` {
		t.Fatalf("answer: %q %s", r.Code, r.Body)
	}
	o := obj(t, b.sent(t, "cA", "call.update").Body)
	if o.Has("exp") || o.Has("now") || mustStr(t, o, "role") != "answer" || len(o) != 8 {
		t.Fatalf("V↔V answer %v", o)
	}
	if st := b.upd(t, id); st.Open != nil {
		t.Fatalf("still open %+v", st)
	}
}

// Who may send it: only the call's device, for an active call; another
// device, no such call, a ringing or ended call all get not_found. A peer's
// from another connection, or signed by another device than the call's, is
// dropped and audited.
func TestUpdateWhoMaySend(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	offer := func(dev string) string { return devUpdate(dev, id, 1, UpdateOffer, "audio", inP("cA"), "") }
	if r := featuretest.Call(b.f, b.h, t1, "desktop", "call.update", offer("dev-desktop")); r.Code != "not_found" {
		t.Errorf("another device: %q", r.Code)
	}
	other := devUpdate("dev-app", newCallID("upd-none"), 1, UpdateOffer, "audio", inP("cA"), "")
	if r := featuretest.Call(b.f, b.h, t1, "app", "call.update", other); r.Code != "not_found" {
		t.Errorf("no such call: %q", r.Code)
	}
	if r := featuretest.Call(b.f, b.h, t1, "agent", "call.update", offer("dev-agent")); r.Code != "forbidden" {
		t.Errorf("an agent: %q", r.Code)
	}
	// Ringing.
	r2 := newSide("cA")
	sk, _ := callwire.NewOfferKey()
	rid := newCallID("upd-ring")
	featuretest.CallExp(r2.f, r2.h, t0, t0.Add(OfferTTL), "connection:cA", "call.offer", peerOffer2("cA", rid, "audio", sk.Public().Bytes(), []int{1}, true, false))
	if r := featuretest.Call(r2.f, r2.h, t1, "app", "call.update", devUpdate("dev-app", rid, 1, UpdateOffer, "audio", inP("cA"), "")); r.Code != "not_found" {
		t.Errorf("a ringing call: %q", r.Code)
	}
	// Past the 12 h limit.
	if r := featuretest.Call(b.f, b.h, t0.Add(MaxCallDuration+2*time.Second), "app", "call.update", offer("dev-app")); r.Code != "not_found" {
		t.Errorf("a stale call: %q", r.Code)
	}
	if b.upd(t, id).Highest != 0 || len(b.h.SentOfType("call.update")) != 0 {
		t.Fatal("a refused update was recorded or sent")
	}
	// The peer: another connection, a device_ik other than the offer's, one
	// that is no key at all.
	b.addConn("cX")
	b.peer(t1, "cX", peerUpd{conn: "cX", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA"),
		dev: featuretest.DeviceKey("another-peer-device")}.body())
	bad := strings.Replace(peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body(),
		`"device_ik":"`, `"device_ik":"AA`, 1)
	b.peer(t1.Add(2*time.Minute), "cA", bad)
	if len(b.h.SentOfType("call.update")) != 0 || b.upd(t, id).Highest != 0 {
		t.Fatal("a peer's update from the wrong sender went through")
	}
	if b.drops("drop.call_update") != 3 || b.drops("drop.call_share") != 0 {
		t.Fatalf("audits %+v", b.h.Activities)
	}
	// Ended: the call's device gets not_found too.
	featuretest.Call(b.f, b.h, t1, "app", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`)
	if r := featuretest.Call(b.f, b.h, t1, "app", "call.update", offer("dev-app")); r.Code != "not_found" {
		t.Errorf("an ended call: %q", r.Code)
	}
}

// The vault keeps the device_ik that signed the peer's side: the offer's
// for an incoming call, the answer's for an outgoing one.
func TestUpdateKeepsPeerDeviceIK(t *testing.T) {
	want := featuretest.DeviceKey("peer-device").Public().(ed25519.PublicKey)
	b, in := activeIn(t, "cA", false)
	a, out := activeOut(t, "cB", false)
	ci, _ := b.f.Get(in)
	co, _ := a.f.Get(out)
	if !bytes.Equal(ci.PeerDeviceIK, want) || !bytes.Equal(co.PeerDeviceIK, want) {
		t.Fatal("the peer's device_ik is not kept")
	}
	g := New(Options{})
	featuretest.RoundTrip(t, b.f, g)
	if c, _ := g.Get(in); !bytes.Equal(c.PeerDeviceIK, want) || !c.Form2 {
		t.Fatal("not kept across a restart")
	}
}

// A form 1 call cannot be updated: bad_request from its device, a peer's
// dropped.
func TestUpdateForm1(t *testing.T) {
	b, id := activeIn(t, "cA", true)
	if r := featuretest.Call(b.f, b.h, t1, "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "audio", inP("cA"), "")); r.Code != "bad_request" || r.Body != nil {
		t.Errorf("device: %q", r.Code)
	}
	a, oid := activeOut(t, "cB", true)
	a.peer(t1, "cB", peerUpd{conn: "cB", id: oid, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: outP("cB")}.body())
	if len(b.h.SentOfType("call.update"))+len(a.h.SentOfType("call.update")) != 0 || a.drops("drop.call_update") != 1 {
		t.Fatal("a form 1 call was updated")
	}
}

// Check 3, the body: bad_request from the device, a drop from the peer.
func TestUpdateBodies(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	good := devUpdate("dev-app", id, 1, UpdateOffer, "audio", inP("cA"), "")
	for name, body := range map[string]string{
		"seq 0":        strings.Replace(good, `"seq":1`, `"seq":0`, 1),
		"seq big":      strings.Replace(good, `"seq":1`, `"seq":65536`, 1),
		"seq string":   strings.Replace(good, `"seq":1`, `"seq":"1"`, 1),
		"seq fraction": strings.Replace(good, `"seq":1`, `"seq":1.5`, 1),
		"role":         strings.Replace(good, `"role":"offer"`, `"role":"update-offer"`, 1),
		"media":        strings.Replace(good, `"media":"audio"`, `"media":"screen"`, 1),
		"sdp empty":    strings.Replace(good, `"sdp":"v=0"`, `"sdp":""`, 1),
		"sdp big":      strings.Replace(good, `"sdp":"v=0"`, `"sdp":"`+strings.Repeat("x", MaxSDP+1)+`"`, 1),
		"no sig":       `{"call_id":"` + id + `","seq":1,"role":"offer","media":"audio","sdp":"v=0"}`,
		"short sig":    `{"call_id":"` + id + `","seq":1,"role":"offer","media":"audio","sdp":"v=0","update_sig":"AAAA"}`,
		"device exp":   devUpdate("dev-app", id, 1, UpdateOffer, "audio", inP("cA"), `,"exp":"`+envelope.FormatTS(t1.Add(UpdateTTL))+`"`),
		"answer exp":   devUpdate("dev-app", id, 1, UpdateAnswer, "audio", inP("cA"), `,"exp":"`+envelope.FormatTS(t1.Add(UpdateTTL))+`"`),
		"no call_id":   `{"seq":1}`,
		"not json":     `[`,
		"dup member":   strings.Replace(good, `"seq":1`, `"seq":1,"seq":2`, 1),
	} {
		if r := featuretest.Call(b.f, b.h, t1, "app", "call.update", body); r.Code != "bad_request" {
			t.Errorf("%s: %q", name, r.Code)
		}
	}
	// SDP at 32 KiB is fine.
	big := strings.Replace(good, `"sdp":"v=0"`, `"sdp":"`+strings.Repeat("x", MaxSDP)+`"`, 1)
	if r := featuretest.Call(b.f, b.h, t1, "app", "call.update", big); !r.OK() {
		t.Fatalf("a 32 KiB SDP: %q", r.Code)
	}
	// The peer: an offer without exp, one more than 90 s ahead, an answer
	// with exp; each dropped, not recorded (one audit per call per minute).
	p, pid := activeOut(t, "cB", false)
	at := t1
	for name, c := range map[string]struct {
		role  string
		ahead time.Duration // 0: no exp
	}{
		"no exp":     {UpdateOffer, 0},
		"far exp":    {UpdateOffer, MaxPeerUpdateExp + time.Millisecond},
		"answer exp": {UpdateAnswer, UpdateTTL},
	} {
		at = at.Add(time.Minute) // past the audit coalescing
		u := peerUpd{conn: "cB", id: pid, seq: 1, role: c.role, media: "audio", p: outP("cB")}
		if c.ahead != 0 {
			u.exp = at.Add(c.ahead)
		}
		p.peer(at, "cB", u.body())
		if len(p.h.SentOfType("call.update")) != 0 || p.upd(t, pid).Highest != 0 {
			t.Fatalf("%s: went through", name)
		}
	}
	if p.drops("drop.call_update") != 3 {
		t.Fatalf("audits %+v", p.h.Activities)
	}
	// Exactly 90 s ahead is taken.
	p.peer(t1, "cB", peerUpd{conn: "cB", id: pid, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(MaxPeerUpdateExp), p: outP("cB")}.body())
	if len(p.h.SentOfType("call.update")) != 1 {
		t.Fatal("an offer 90 s ahead was dropped")
	}
}

// Check 4: a device's update_sig under its paired record over mu from the
// vault's own records (bad_request, drop.call_share); a peer's vault_sig
// under the pinned ik and device_sig under the kept device_ik.
func TestUpdateSignatures(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	wrongParties := callwire.Parties{Caller: inP("cA").Callee, Callee: inP("cA").Caller}
	for name, body := range map[string]string{
		"another key":     devUpdate("dev-desktop", id, 1, UpdateOffer, "audio", inP("cA"), ""),
		"swapped parties": devUpdate("dev-app", id, 1, UpdateOffer, "audio", wrongParties, ""),
		"as an answer":    strings.Replace(devUpdate("dev-app", id, 1, UpdateAnswer, "audio", inP("cA"), ""), `"role":"answer"`, `"role":"offer"`, 1),
		"another seq":     strings.Replace(devUpdate("dev-app", id, 2, UpdateOffer, "audio", inP("cA"), ""), `"seq":2`, `"seq":1`, 1),
		"another media":   strings.Replace(devUpdate("dev-app", id, 1, UpdateOffer, "video", inP("cA"), ""), `"media":"video"`, `"media":"audio"`, 1),
	} {
		b.h.Reset()
		if r := featuretest.Call(b.f, b.h, t1, "app", "call.update", body); r.Code != "bad_request" || !b.h.HasActivity("drop.call_share") {
			t.Errorf("%s: %q", name, r.Code)
		}
	}
	if b.upd(t, id).Highest != 0 || len(b.h.SentOfType("call.update")) != 0 {
		t.Fatal("recorded or sent")
	}
	// The peer.
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x99}, 32))
	at := t1
	for name, u := range map[string]peerUpd{
		"vault":   {vlt: other},
		"parties": {p: callwire.Parties{Caller: inP("cA").Callee, Callee: inP("cA").Caller}},
		"seq":     {signedSeq: 2},
	} {
		u.conn, u.id, u.seq, u.role, u.media, u.exp = "cA", id, 1, UpdateOffer, "audio", at.Add(UpdateTTL)
		if u.p.Caller == nil {
			u.p = inP("cA")
		}
		b.h.Reset()
		b.peer(at, "cA", u.body())
		if len(b.h.SentOfType("call.update")) != 0 || b.drops("drop.call_share") != 1 || b.upd(t, id).Highest != 0 {
			t.Errorf("%s: %+v", name, b.h.Activities)
		}
		at = at.Add(time.Minute)
	}
}

// Check 5 for offers: busy while an offer is open (until its exp); the seq
// greater than the highest (stale: bad_request with {highest}) and at most
// 16 above it.
func TestUpdateSeqAndBusy(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	call := func(now time.Time, seq int) featuretest.Result {
		return featuretest.Call(b.f, b.h, now, "app", "call.update", devUpdate("dev-app", id, seq, UpdateOffer, "audio", inP("cA"), ""))
	}
	if r := call(t1, 17); r.Code != "bad_request" || r.Body != nil {
		t.Fatalf("17 above: %q %s", r.Code, r.Body)
	}
	if r := call(t1, 16); !r.OK() {
		t.Fatalf("16 above: %q", r.Code)
	}
	if r := call(t1.Add(time.Second), 17); r.Code != "busy" {
		t.Fatalf("while open: %q", r.Code)
	}
	if r := call(t1.Add(UpdateTTL-time.Millisecond), 3); r.Code != "busy" {
		t.Fatalf("busy comes first: %q", r.Code)
	}
	// At exp it is no longer open for busy (its grace keeps it only for its
	// answer); a stale seq is answered with the highest.
	r := call(t1.Add(UpdateTTL), 16)
	if r.Code != "bad_request" || string(r.Body) != `{"highest":16}` {
		t.Fatalf("stale: %q %s", r.Code, r.Body)
	}
	if r := call(t1.Add(UpdateTTL), 17); !r.OK() {
		t.Fatalf("next: %q", r.Code)
	}
	if st := b.upd(t, id); st.Highest != 17 || st.PriorHighest != 16 || st.OwnLast != 17 {
		t.Fatalf("%+v", st)
	}
	// A peer's offer open: the device is busy until its exp.
	b2, id2 := activeIn(t, "cA", false)
	b2.peer(t1, "cA", peerUpd{conn: "cA", id: id2, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(20 * time.Second), p: inP("cA")}.body())
	if r := featuretest.Call(b2.f, b2.h, t1.Add(19*time.Second), "app", "call.update", devUpdate("dev-app", id2, 2, UpdateOffer, "audio", inP("cA"), "")); r.Code != "busy" {
		t.Fatalf("peer's open: %q", r.Code)
	}
	// The peer: out of range dropped and not recorded; in range recorded.
	b3, id3 := activeIn(t, "cA", false)
	b3.peer(t1, "cA", peerUpd{conn: "cA", id: id3, seq: 17, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	if st := b3.upd(t, id3); st.Highest != 0 || len(b3.h.SentOfType("call.update")) != 0 {
		t.Fatalf("17 above recorded: %+v", st)
	}
	b3.peer(t1, "cA", peerUpd{conn: "cA", id: id3, seq: 16, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	if st := b3.upd(t, id3); st.Highest != 16 || len(b3.h.SentOfType("call.update")) != 1 {
		t.Fatalf("16 above: %+v", st)
	}
	b3.h.Reset()
	// Its second offer while the first is open fails check 5: dropped,
	// audited (coalesced here with the drop above), and nothing recorded.
	b3.peer(t1.Add(time.Second), "cA", peerUpd{conn: "cA", id: id3, seq: 18, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	if st := b3.upd(t, id3); st.Highest != 16 || st.Open.Seq != 16 || len(b3.h.SentOfType("call.update")) != 0 {
		t.Fatalf("second while open: %+v", st)
	}
	// A stale one after its exp: dropped, not recorded; the next one is taken.
	b3.peer(t1.Add(time.Minute), "cA", peerUpd{conn: "cA", id: id3, seq: 16, role: UpdateOffer, media: "audio", exp: t1.Add(time.Minute + UpdateTTL), p: inP("cA")}.body())
	if len(b3.h.SentOfType("call.update")) != 0 {
		t.Fatal("a replayed seq went through")
	}
	// 17 is above the highest (the dropped 18 was not recorded).
	b3.peer(t1.Add(time.Minute), "cA", peerUpd{conn: "cA", id: id3, seq: 17, role: UpdateOffer, media: "audio", exp: t1.Add(time.Minute + UpdateTTL), p: inP("cA")}.body())
	if len(b3.h.SentOfType("call.update")) != 1 || b3.upd(t, id3).Highest != 17 {
		t.Fatalf("the next seq: %+v", b3.upd(t, id3))
	}
}

// A peer's answer to its own open offer (only an offer of this vault's
// device can be answered by the peer) is dropped, nothing forwarded.
func TestUpdatePeerAnswersItsOwnOffer(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	b.h.Reset()
	b.peer(t1.Add(time.Second), "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateAnswer, media: "audio", p: inP("cA")}.body())
	if st := b.upd(t, id); len(b.h.SentOfType("call.update")) != 0 || b.drops("drop.call_update") != 1 || st.Open == nil || st.Open.Seq != 1 {
		t.Fatalf("forwarded or closed: %+v %+v", b.h.Sent, st)
	}
}

// A call is form 2 only when its offer had form 2 and its answer did too: a
// form 2 answer to a form 1 offer leaves it not updatable, both ways.
func TestUpdateForm2BothWays(t *testing.T) {
	sk, _ := callwire.NewOfferKey()
	ek := sk.Public().Bytes()
	// Incoming: a form 1 offer, answered in form 2 by the device.
	b := newSide("cA")
	id := newCallID("upd-mixed-in")
	featuretest.CallExp(b.f, b.h, t0, t0.Add(OfferTTL), "connection:cA", "call.offer", peerOffer("cA", id, "audio", ek))
	enc, _, _ := callwire.Answer2(ek, id, inP("cA"))
	if r := featuretest.Call(b.f, b.h, t0.Add(time.Second), "app", "call.answer", answerBody2P("dev-app", id, enc, 1, []int{1}, make([]byte, 32), inP("cA"))); !r.OK() {
		t.Fatalf("answer: %q", r.Code)
	}
	if c, _ := b.f.Get(id); c.State != StateActive || c.Offer2 || c.Form2 {
		t.Fatalf("incoming %+v", c)
	}
	if r := featuretest.Call(b.f, b.h, t1, "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "audio", inP("cA"), "")); r.Code != "bad_request" {
		t.Fatalf("incoming device: %q", r.Code)
	}
	b.h.Reset()
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	if len(b.h.SentOfType("call.update")) != 0 || b.drops("drop.call_update") != 1 {
		t.Fatal("incoming: a peer's update went through")
	}
	// Outgoing: a form 1 call.start, answered in form 2 by the peer.
	a := newSide("cB")
	oid := newCallID("upd-mixed-out")
	if r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBodyID("cB", oid, ek)); !r.OK() {
		t.Fatalf("start: %q", r.Code)
	}
	enc2, _, _ := callwire.Answer2(ek, oid, outP("cB"))
	featuretest.Call(a.f, a.h, t0.Add(time.Second), "connection:cB", "call.answer", peerAnswerSigned("cB", oid, enc2,
		callwire.AnswerMessage2(oid, 1, []int{1}, outP("cB"), enc2), `,"suite":1,"offered":[1],"confirm":"`+b64(make([]byte, 32))+`"`))
	if c, _ := a.f.Get(oid); c.State != StateActive || c.Offer2 || c.Form2 {
		t.Fatalf("outgoing %+v", c)
	}
	if r := featuretest.Call(a.f, a.h, t1, "app", "call.update", devUpdate("dev-app", oid, 1, UpdateOffer, "audio", outP("cB"), "")); r.Code != "bad_request" {
		t.Fatalf("outgoing device: %q", r.Code)
	}
	a.h.Reset()
	a.peer(t1, "cB", peerUpd{conn: "cB", id: oid, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: outP("cB")}.body())
	if len(a.h.SentOfType("call.update")) != 0 || a.drops("drop.call_update") != 1 {
		t.Fatal("outgoing: a peer's update went through")
	}
}

// Check 5 for answers: an open offer of the other side with that seq; the
// answerer's vault is strict at exp, the offerer's takes one up to exp + 5 s.
func TestUpdateAnswers(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	ans := func(now time.Time, seq int) featuretest.Result {
		return featuretest.Call(b.f, b.h, now, "app", "call.update", devUpdate("dev-app", id, seq, UpdateAnswer, "audio", inP("cA"), ""))
	}
	if r := ans(t1, 1); r.Code != "bad_request" {
		t.Fatalf("no offer: %q", r.Code)
	}
	exp := t1.Add(UpdateTTL)
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: exp, p: inP("cA")}.body())
	if r := ans(t1, 2); r.Code != "bad_request" {
		t.Fatalf("wrong seq: %q", r.Code)
	}
	if r := ans(exp, 1); r.Code != "bad_request" {
		t.Fatalf("at exp: %q", r.Code)
	}
	if r := ans(exp.Add(-time.Millisecond), 1); !r.OK() {
		t.Fatalf("before exp: %q", r.Code)
	}
	if r := ans(exp.Add(-time.Millisecond), 1); r.Code != "bad_request" {
		t.Fatalf("answered twice: %q", r.Code)
	}
	// A device does not answer its own offer.
	if r := featuretest.Call(b.f, b.h, t1.Add(time.Minute), "app", "call.update", devUpdate("dev-app", id, 2, UpdateOffer, "audio", inP("cA"), "")); !r.OK() {
		t.Fatalf("own offer: %q", r.Code)
	}
	if r := ans(t1.Add(time.Minute), 2); r.Code != "bad_request" {
		t.Fatalf("answering its own offer: %q", r.Code)
	}

	// The offerer's vault: the grace.
	a, oid := activeOut(t, "cB", false)
	if r := featuretest.Call(a.f, a.h, t1, "app", "call.update", devUpdate("dev-app", oid, 1, UpdateOffer, "audio", outP("cB"), "")); !r.OK() {
		t.Fatal(r.Code)
	}
	a.h.Reset()
	pans := func(now time.Time, seq int) {
		a.peer(now, "cB", peerUpd{conn: "cB", id: oid, seq: seq, role: UpdateAnswer, media: "audio", p: outP("cB")}.body())
	}
	pans(t1, 2) // no such offer
	if len(a.h.SentOfType("call.update")) != 0 || a.drops("drop.call_update") != 1 {
		t.Fatal("an answer to another seq went through")
	}
	// An answer carrying exp is malformed, even to the open offer.
	a.peer(t1, "cB", peerUpd{conn: "cB", id: oid, seq: 1, role: UpdateAnswer, media: "audio", exp: exp, p: outP("cB")}.body())
	if len(a.h.SentOfType("call.update")) != 0 {
		t.Fatal("an answer with exp went through")
	}
	pans(exp.Add(UpdateGrace-time.Millisecond), 1)
	if len(a.h.SentOfType("call.update")) != 1 {
		t.Fatal("an answer in the grace was dropped")
	}
	pans(exp.Add(UpdateGrace), 1) // a second answer to it
	if len(a.h.SentOfType("call.update")) != 1 {
		t.Fatal("a second answer was forwarded")
	}
}

// A very late answer: after the grace, the offerer's vault still forwards
// one answer to its device's last offer while no newer offer was accepted
// since; never after a newer one.
func TestUpdateVeryLateAnswer(t *testing.T) {
	a, id := activeOut(t, "cB", false)
	if r := featuretest.Call(a.f, a.h, t1, "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "audio", outP("cB"), "")); !r.OK() {
		t.Fatal(r.Code)
	}
	late := t1.Add(time.Minute)
	tickAt(a, late)
	if st := a.upd(t, id); st.Open != nil || st.OwnLast != 1 {
		t.Fatalf("housekeeping %+v", st)
	}
	a.h.Reset()
	pans := func(seq int) {
		a.peer(late, "cB", peerUpd{conn: "cB", id: id, seq: seq, role: UpdateAnswer, media: "audio", p: outP("cB")}.body())
	}
	pans(1)
	if len(a.h.SentOfType("call.update")) != 1 {
		t.Fatal("the very late answer was not forwarded")
	}
	pans(1)
	if len(a.h.SentOfType("call.update")) != 1 {
		t.Fatal("forwarded twice")
	}
	// A newer offer accepted since (the peer's): none.
	a2, id2 := activeOut(t, "cB", false)
	featuretest.Call(a2.f, a2.h, t1, "app", "call.update", devUpdate("dev-app", id2, 1, UpdateOffer, "audio", outP("cB"), ""))
	a2.peer(late, "cB", peerUpd{conn: "cB", id: id2, seq: 2, role: UpdateOffer, media: "audio", exp: late.Add(UpdateTTL), p: outP("cB")}.body())
	a2.h.Reset()
	a2.peer(late.Add(time.Minute), "cB", peerUpd{conn: "cB", id: id2, seq: 1, role: UpdateAnswer, media: "audio", p: outP("cB")}.body())
	if len(a2.h.SentOfType("call.update")) != 0 {
		t.Fatal("a late answer after a newer offer")
	}
	// A newer seq only recorded since (the callee's offer dropped in a glare
	// at this, the caller's, vault) was not accepted: the very late answer
	// still goes, once.
	a3, id3 := activeOut(t, "cB", false)
	featuretest.Call(a3.f, a3.h, t1, "app", "call.update", devUpdate("dev-app", id3, 1, UpdateOffer, "audio", outP("cB"), ""))
	a3.peer(t1.Add(time.Second), "cB", peerUpd{conn: "cB", id: id3, seq: 2, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: outP("cB")}.body())
	if st := a3.upd(t, id3); st.Highest != 2 || st.OwnLast != 1 {
		t.Fatalf("setup %+v", st)
	}
	a3.h.Reset()
	a3.peer(late, "cB", peerUpd{conn: "cB", id: id3, seq: 1, role: UpdateAnswer, media: "audio", p: outP("cB")}.body())
	if len(a3.h.SentOfType("call.update")) != 1 || a3.upd(t, id3).Highest != 2 {
		t.Fatal("a very late answer after a recorded (not accepted) offer was dropped")
	}
	a3.peer(late, "cB", peerUpd{conn: "cB", id: id3, seq: 1, role: UpdateAnswer, media: "audio", p: outP("cB")}.body())
	if len(a3.h.SentOfType("call.update")) != 1 {
		t.Fatal("forwarded twice")
	}
}

// Check 6: 10 offers from each side in 10 minutes; the 11th is limit
// {limit: "call_updates", max: 10} from the device, dropped from the peer
// (its seq still counts). Answers are not counted. The counts are gone at
// lock and unlock.
func TestUpdateRateCap(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	at := t1
	seq := 0
	for i := 0; i < UpdateRateMax; i++ {
		seq++
		if r := featuretest.Call(b.f, b.h, at, "app", "call.update", devUpdate("dev-app", id, seq, UpdateOffer, "audio", inP("cA"), "")); !r.OK() {
			t.Fatalf("offer %d: %q", i, r.Code)
		}
		at = at.Add(UpdateTTL)
	}
	r := featuretest.Call(b.f, b.h, at, "app", "call.update", devUpdate("dev-app", id, seq+1, UpdateOffer, "audio", inP("cA"), ""))
	if r.Code != "limit" || string(r.Body) != `{"limit":"call_updates","max":10}` {
		t.Fatalf("11th: %q %s", r.Code, r.Body)
	}
	if b.upd(t, id).Highest != seq {
		t.Fatal("a refused offer was recorded")
	}
	// The peer's side counts apart: its offers and the device's answers.
	pseq := seq
	for i := 0; i < UpdateRateMax; i++ {
		pseq++
		b.peer(at, "cA", peerUpd{conn: "cA", id: id, seq: pseq, role: UpdateOffer, media: "audio", exp: at.Add(UpdateTTL), p: inP("cA")}.body())
		if r := featuretest.Call(b.f, b.h, at, "app", "call.update", devUpdate("dev-app", id, pseq, UpdateAnswer, "audio", inP("cA"), "")); !r.OK() {
			t.Fatalf("answer %d: %q", i, r.Code)
		}
	}
	b.h.Reset()
	pseq++
	b.peer(at, "cA", peerUpd{conn: "cA", id: id, seq: pseq, role: UpdateOffer, media: "audio", exp: at.Add(UpdateTTL), p: inP("cA")}.body())
	if len(b.h.SentOfType("call.update")) != 0 || b.upd(t, id).Highest != pseq || b.drops("drop.call_update") != 1 {
		t.Fatalf("the peer's 11th: %+v", b.upd(t, id))
	}
	// After the window the device may again.
	later := t1.Add(UpdateRateWindow + time.Second)
	pseq++
	if r := featuretest.Call(b.f, b.h, later, "app", "call.update", devUpdate("dev-app", id, pseq, UpdateOffer, "audio", inP("cA"), "")); !r.OK() {
		t.Fatalf("after the window: %q", r.Code)
	}
	// Lock and unlock: counts gone. The same feature value loads its state
	// again with all 10 of the device's offers in the window; an 11th is
	// taken.
	b2, id2 := activeIn(t, "cA", false)
	at2, seq2 := t1, 0
	for i := 0; i < UpdateRateMax; i++ {
		seq2++
		if r := featuretest.Call(b2.f, b2.h, at2, "app", "call.update", devUpdate("dev-app", id2, seq2, UpdateOffer, "audio", inP("cA"), "")); !r.OK() {
			t.Fatalf("offer %d: %q", i, r.Code)
		}
		at2 = at2.Add(UpdateTTL)
	}
	raw, err := b2.f.Save()
	if err != nil || b2.f.Load(raw) != nil {
		t.Fatal("reload")
	}
	if r := featuretest.Call(b2.f, b2.h, at2, "app", "call.update", devUpdate("dev-app", id2, seq2+1, UpdateOffer, "audio", inP("cA"), "")); !r.OK() {
		t.Fatalf("after an unlock: %q %s", r.Code, r.Body)
	}
	g := New(Options{})
	featuretest.RoundTrip(t, b.f, g)
	if len(g.updRate) != 0 {
		t.Fatal("rate counts kept across an unlock")
	}
}

// Glare inside a call: the caller's offer wins. The caller's vault drops the
// callee's offer (audited, its seq counts); the callee's vault accepts the
// caller's while its own is open, if its seq exceeds prior_highest, and its
// own is no longer open.
func TestUpdateGlare(t *testing.T) {
	a, id := activeOut(t, "cB", false) // the caller's vault
	featuretest.Call(a.f, a.h, t1, "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "audio", outP("cB"), ""))
	a.h.Reset()
	// (An equal seq is stale here; the callee's device saw a higher one.)
	a.peer(t1.Add(time.Second), "cB", peerUpd{conn: "cB", id: id, seq: 2, role: UpdateOffer, media: "video", exp: t1.Add(UpdateTTL), p: outP("cB")}.body())
	if st := a.upd(t, id); len(a.h.SentOfType("call.update")) != 0 || a.drops("drop.call_update") != 1 || st.Open == nil || !st.Open.Own || st.Highest != 2 {
		t.Fatalf("caller's vault: %+v", st)
	}
	b, bid := activeIn(t, "cA", false) // the called vault
	featuretest.Call(b.f, b.h, t1, "app", "call.update", devUpdate("dev-app", bid, 1, UpdateOffer, "video", inP("cA"), ""))
	b.h.Reset()
	b.peer(t1.Add(time.Second), "cA", peerUpd{conn: "cA", id: bid, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	st := b.upd(t, bid)
	if len(b.h.SentOfType("call.update")) != 1 || st.Open == nil || st.Open.Own || st.Open.Seq != 1 || st.OwnLast != 0 {
		t.Fatalf("called vault: %+v", st)
	}
	// Its device answers the caller's offer.
	if r := featuretest.Call(b.f, b.h, t1.Add(2*time.Second), "app", "call.update", devUpdate("dev-app", bid, 1, UpdateAnswer, "audio", inP("cA"), "")); !r.OK() {
		t.Fatalf("answer: %q", r.Code)
	}
	// At the called vault the caller's seq must still exceed prior_highest.
	c, cid := activeIn(t, "cA", false)
	c.peer(t1, "cA", peerUpd{conn: "cA", id: cid, seq: 3, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	featuretest.Call(c.f, c.h, t1, "app", "call.update", devUpdate("dev-app", cid, 3, UpdateAnswer, "audio", inP("cA"), ""))
	featuretest.Call(c.f, c.h, t1.Add(time.Second), "app", "call.update", devUpdate("dev-app", cid, 4, UpdateOffer, "audio", inP("cA"), ""))
	c.h.Reset()
	c.peer(t1.Add(2*time.Second), "cA", peerUpd{conn: "cA", id: cid, seq: 3, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	if st := c.upd(t, cid); len(c.h.SentOfType("call.update")) != 0 || st.Open == nil || !st.Open.Own {
		t.Fatalf("a seq at prior_highest: %+v", st)
	}
	c.peer(t1.Add(2*time.Second), "cA", peerUpd{conn: "cA", id: cid, seq: 4, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	if st := c.upd(t, cid); len(c.h.SentOfType("call.update")) != 1 || st.Open.Own {
		t.Fatalf("a seq above prior_highest: %+v", st)
	}
	// The callee's offer first: the caller's own is busy.
	a2, id2 := activeOut(t, "cB", false)
	a2.peer(t1, "cB", peerUpd{conn: "cB", id: id2, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: outP("cB")}.body())
	if r := featuretest.Call(a2.f, a2.h, t1.Add(time.Second), "app", "call.update", devUpdate("dev-app", id2, 1, UpdateOffer, "video", outP("cB"), "")); r.Code != "busy" {
		t.Fatalf("caller's own after the callee's: %q", r.Code)
	}
}

// A peer's offer whose exp has passed is recorded and not forwarded.
func TestUpdateExpiredPeerOffer(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 2, role: UpdateOffer, media: "audio", exp: t1, p: inP("cA")}.body())
	if st := b.upd(t, id); len(b.h.SentOfType("call.update")) != 0 || st.Highest != 2 || st.Open != nil {
		t.Fatalf("%+v", st)
	}
	if r := featuretest.Call(b.f, b.h, t1, "app", "call.update", devUpdate("dev-app", id, 2, UpdateOffer, "audio", inP("cA"), "")); r.Code != "bad_request" || string(r.Body) != `{"highest":2}` {
		t.Fatalf("the device catches up: %q %s", r.Code, r.Body)
	}
}

// Housekeeping clears an open offer from the vault's own device at exp + 5 s
// and the peer's at exp; the record (no SDP) survives a restart.
func TestUpdateHousekeepingAndState(t *testing.T) {
	a, id := activeOut(t, "cB", false)
	featuretest.Call(a.f, a.h, t1, "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "audio", outP("cB"), ""))
	exp := t1.Add(UpdateTTL)
	tickAt(a, exp.Add(UpdateGrace-time.Millisecond))
	if a.upd(t, id).Open == nil {
		t.Fatal("cleared before exp + 5 s")
	}
	raw, _ := a.f.Save()
	if bytes.Contains(raw, []byte("v=0")) || !bytes.Contains(raw, []byte(`"v":3`)) {
		t.Fatalf("state %s", raw)
	}
	g := New(Options{})
	featuretest.RoundTrip(t, a.f, g)
	if c, _ := g.Get(id); c.Upd == nil || c.Upd.Highest != 1 || c.Upd.OwnLast != 1 || c.Upd.Open == nil || !c.Upd.Open.Exp.Equal(exp) || !c.Upd.Open.Own {
		t.Fatalf("after a restart %+v", c.Upd)
	}
	// A replay of the accepted offer's seq after the restart is stale.
	if r := featuretest.Call(g, a.h, exp.Add(time.Minute), "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "audio", outP("cB"), "")); r.Code != "bad_request" {
		t.Fatalf("replayed after a restart: %q", r.Code)
	}
	tickAt(a, exp.Add(UpdateGrace))
	if a.upd(t, id).Open != nil {
		t.Fatal("not cleared at exp + 5 s")
	}
	b, bid := activeIn(t, "cA", false)
	b.peer(t1, "cA", peerUpd{conn: "cA", id: bid, seq: 1, role: UpdateOffer, media: "audio", exp: exp, p: inP("cA")}.body())
	tickAt(b, exp.Add(-time.Millisecond))
	if b.upd(t, bid).Open == nil {
		t.Fatal("the peer's cleared before exp")
	}
	tickAt(b, exp)
	if b.upd(t, bid).Open != nil {
		t.Fatal("the peer's not cleared at exp")
	}
	// A state of version 2 (before call.update) still loads; its calls
	// cannot be updated (no form recorded: fail closed).
	old := New(Options{})
	if err := old.Load(json.RawMessage(`{"v":2,"calls":{"` + bid + `":{"id":"` + bid + `","conn":"cA","dir":"in","media":"audio","state":"active","device":"dev-app","answered":"` + t1.Format(time.RFC3339Nano) + `"}}}`)); err != nil {
		t.Fatal(err)
	}
	if r := featuretest.Call(old, b.h, t1, "app", "call.update", devUpdate("dev-app", bid, 1, UpdateOffer, "audio", inP("cA"), "")); r.Code != "bad_request" {
		t.Fatalf("a call from before: %q", r.Code)
	}
}

// An accepted offer starts the call's 256 ICE count again; a refused one
// does not.
func TestUpdateResetsICE(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	b.f.calls[id].ICE = MaxICEPerCall
	featuretest.Call(b.f, b.h, t1, "app", "call.update", devUpdate("dev-app", id, 17, UpdateOffer, "audio", inP("cA"), ""))
	if c, _ := b.f.Get(id); c.ICE != MaxICEPerCall {
		t.Fatal("a refused offer reset the count")
	}
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	if c, _ := b.f.Get(id); c.ICE != 0 {
		t.Fatal("an accepted peer offer kept the count")
	}
}

// A peer vault's drops are audited once per call per minute.
func TestUpdateDropAuditCoalesced(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	bad := peerUpd{conn: "cA", id: id, seq: 40, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body()
	for i := 0; i < 5; i++ {
		b.peer(t1.Add(time.Duration(i)*time.Second), "cA", bad)
	}
	if b.drops("drop.call_update") != 1 {
		t.Fatalf("audits %d", b.drops("drop.call_update"))
	}
	b.peer(t1.Add(UpdateAuditEvery), "cA", bad)
	if b.drops("drop.call_update") != 2 {
		t.Fatalf("after a minute %d", b.drops("drop.call_update"))
	}
	for _, a := range b.h.Activities {
		if a.Kind == "drop.call_update" && (a.Ref != id || a.ConnectionID != "cA") {
			t.Fatalf("%+v", a)
		}
	}
	// Made-up call ids are coalesced per connection.
	for i := 0; i < 5; i++ {
		b.peer(t1, "cA", peerUpd{conn: "cA", id: newCallID("upd-made-up"), seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	}
	if b.drops("drop.call_update") != 3 {
		t.Fatalf("made-up ids: %d", b.drops("drop.call_update"))
	}
}

// Parsing never panics and refuses what isn't a body.
func FuzzParseUpdate(f *testing.F) {
	f.Add([]byte(`{"call_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0A","seq":1,"role":"offer","media":"audio","sdp":"v=0","update_sig":"`+b64(make([]byte, 64))+`"}`), false)
	f.Add([]byte(`{"call_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0A","seq":1,"role":"offer","media":"audio","sdp":"v=0","exp":"2026-10-03T12:00:00.000Z"}`), true)
	f.Fuzz(func(t *testing.T, b []byte, peer bool) {
		u, err := ParseUpdate(b, peer)
		if err == nil && (u.Seq < 1 || u.Seq > callwire.MaxUpdateSeq || u.SDP == "" || len(u.SDP) > MaxSDP) {
			t.Fatalf("%+v", u)
		}
	})
}

// Two vaults end to end: a form 2 call, then an update offer from the
// caller's device through both vaults to the callee's device and its answer
// back; each vault builds mu from its own records and checks the other's.
func TestUpdateBetweenVaults(t *testing.T) {
	a, b := newSide("cB"), newSide("cA")
	link(a, b)
	p := callwire.Parties{Caller: a.h.IK, Callee: b.h.IK}
	sk, _ := callwire.NewOfferKey()
	ek := sk.Public().Bytes()
	id := newCallID("upd-e2e")
	if r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBody2P("cB", id, ek, []int{1}, p)); !r.OK() {
		t.Fatalf("start: %q", r.Code)
	}
	off := a.sent(t, "cB", "call.offer")
	featuretest.CallExp(b.f, b.h, t0, off.Opt.Exp, "connection:cA", "call.offer", string(off.Body))
	enc, _, _ := callwire.Answer2(ek, id, p)
	if r := featuretest.Call(b.f, b.h, t0.Add(time.Second), "app", "call.answer", answerBody2P("dev-app", id, enc, 1, []int{1}, make([]byte, 32), p)); !r.OK() {
		t.Fatalf("answer: %q", r.Code)
	}
	featuretest.Call(a.f, a.h, t0.Add(time.Second), "connection:cB", "call.answer", string(b.sent(t, "cA", "call.answer").Body))
	a.h.Reset()
	b.h.Reset()
	if r := featuretest.Call(a.f, a.h, t1, "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "video", p, "")); !r.OK() {
		t.Fatalf("offer: %q", r.Code)
	}
	featuretest.Call(b.f, b.h, t1, "connection:cA", "call.update", string(a.sent(t, "cB", "call.update").Body))
	got := obj(t, b.sent(t, "dev-app", "call.update").Body)
	gd, _ := got.Base64("device_ik", 32)
	gs, _ := got.Base64("device_sig", 64)
	gv, _ := got.Base64("vault_sig", 64)
	gp, _ := got.Base64("peer_ik", 32)
	// What the callee's device checks: vault_sig under peer_ik, device_sig
	// under device_ik, over the same mu.
	if callwire.VerifyShare(gp, gd, callwire.UpdateMessage(callwire.RoleUpdateOffer, id, 1, "video", p), gs, gv) != nil {
		t.Fatal("the callee's device can't verify the offer")
	}
	if r := featuretest.Call(b.f, b.h, t1.Add(time.Second), "app", "call.update", devUpdate("dev-app", id, 1, UpdateAnswer, "video", p, "")); !r.OK() {
		t.Fatalf("answer: %q", r.Code)
	}
	featuretest.Call(a.f, a.h, t1.Add(time.Second), "connection:cB", "call.update", string(b.sent(t, "cA", "call.update").Body))
	back := obj(t, a.sent(t, "dev-app", "call.update").Body)
	if mustStr(t, back, "role") != "answer" || a.upd(t, id).Open != nil || b.upd(t, id).Open != nil ||
		a.upd(t, id).Highest != 1 || b.upd(t, id).Highest != 1 {
		t.Fatalf("after the exchange: %v", back)
	}
}

// An outgoing call still ringing cannot be updated by its own device.
func TestUpdateOutgoingRinging(t *testing.T) {
	a := newSide("cB")
	sk, _ := callwire.NewOfferKey()
	id := newCallID("upd-ring-out")
	if r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBody2("cB", id, sk.Public().Bytes(), []int{1})); !r.OK() {
		t.Fatalf("start: %q", r.Code)
	}
	if r := featuretest.Call(a.f, a.h, t0.Add(time.Second), "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "audio", outP("cB"), "")); r.Code != "not_found" {
		t.Fatalf("ringing: %q", r.Code)
	}
}

// The callee's offer reaching the caller's vault during the grace of the
// caller's own offer (exp to exp + 5 s) is accepted and ends that grace: an
// answer to the caller's offer no longer goes.
func TestUpdatePeerOfferInTheGrace(t *testing.T) {
	a, id := activeOut(t, "cB", false)
	featuretest.Call(a.f, a.h, t1, "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "audio", outP("cB"), ""))
	exp := t1.Add(UpdateTTL)
	a.h.Reset()
	a.peer(exp.Add(2*time.Second), "cB", peerUpd{conn: "cB", id: id, seq: 2, role: UpdateOffer, media: "video", exp: exp.Add(UpdateTTL), p: outP("cB")}.body())
	if st := a.upd(t, id); len(a.h.SentOfType("call.update")) != 1 || st.Open == nil || st.Open.Own || st.Open.Seq != 2 || st.OwnLast != 0 {
		t.Fatalf("in the grace: %+v", st)
	}
	a.h.Reset()
	a.peer(exp.Add(3*time.Second), "cB", peerUpd{conn: "cB", id: id, seq: 1, role: UpdateAnswer, media: "audio", p: outP("cB")}.body())
	if len(a.h.SentOfType("call.update")) != 0 {
		t.Fatal("an answer to the offer whose grace ended went through")
	}
}

// The recorded highest never goes down: on the called side the caller's
// offer may be below the callee's own open one, and the highest stays.
func TestUpdateHighestNeverDown(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	if r := featuretest.Call(b.f, b.h, t1, "app", "call.update", devUpdate("dev-app", id, 5, UpdateOffer, "audio", inP("cA"), "")); !r.OK() {
		t.Fatal(r.Code)
	}
	b.peer(t1.Add(time.Second), "cA", peerUpd{conn: "cA", id: id, seq: 2, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	if st := b.upd(t, id); st.Open == nil || st.Open.Seq != 2 || st.Highest != 5 {
		t.Fatalf("%+v", st)
	}
	featuretest.Call(b.f, b.h, t1.Add(2*time.Second), "app", "call.update", devUpdate("dev-app", id, 2, UpdateAnswer, "audio", inP("cA"), ""))
	if r := featuretest.Call(b.f, b.h, t1.Add(3*time.Second), "app", "call.update", devUpdate("dev-app", id, 5, UpdateOffer, "audio", inP("cA"), "")); r.Code != "bad_request" || string(r.Body) != `{"highest":5}` {
		t.Fatalf("seq 5 again: %q %s", r.Code, r.Body)
	}
}

// A peer's offer's SDP is never in the state either.
func TestUpdatePeerSDPNotStored(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	body := strings.Replace(peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body(),
		`"sdp":"v=1"`, `"sdp":"v=0 peer-sdp-marker"`, 1)
	b.peer(t1, "cA", body)
	if !strings.Contains(string(b.sent(t, "dev-app", "call.update").Body), "peer-sdp-marker") {
		t.Fatal("not forwarded")
	}
	raw, _ := b.f.Save()
	if bytes.Contains(raw, []byte("peer-sdp-marker")) || b.upd(t, id).Open == nil {
		t.Fatalf("state %s", raw)
	}
}

// The rate window is 10 minutes: an offer counts until 10 minutes after it.
func TestUpdateRateWindow(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	at := t1
	for seq := 1; seq <= UpdateRateMax; seq++ {
		if r := featuretest.Call(b.f, b.h, at, "app", "call.update", devUpdate("dev-app", id, seq, UpdateOffer, "audio", inP("cA"), "")); !r.OK() {
			t.Fatalf("offer %d: %q", seq, r.Code)
		}
		at = at.Add(UpdateTTL)
	}
	off := func(now time.Time) string {
		return featuretest.Call(b.f, b.h, now, "app", "call.update", devUpdate("dev-app", id, UpdateRateMax+1, UpdateOffer, "audio", inP("cA"), "")).Code
	}
	if c := off(t1.Add(UpdateRateWindow - time.Millisecond)); c != "limit" {
		t.Fatalf("just inside the window: %q", c)
	}
	if c := off(t1.Add(UpdateRateWindow)); c != "" {
		t.Fatalf("at the window's end: %q", c)
	}
}

// A send that fails records nothing: an offer is not recorded or counted,
// an answer leaves the peer's offer open.
func TestUpdateFailedSend(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	b.h.DownConns["cA"] = true
	if r := featuretest.Call(b.f, b.h, t1, "app", "call.update", devUpdate("dev-app", id, 1, UpdateOffer, "audio", inP("cA"), "")); r.Code != "connection_unavailable" {
		t.Fatalf("offer: %q", r.Code)
	}
	if st := b.upd(t, id); st.Highest != 0 || st.Open != nil || len(b.f.updRate[updateRateKey(id, true)]) != 0 {
		t.Fatalf("recorded %+v", st)
	}
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(UpdateTTL), p: inP("cA")}.body())
	if r := featuretest.Call(b.f, b.h, t1.Add(time.Second), "app", "call.update", devUpdate("dev-app", id, 1, UpdateAnswer, "audio", inP("cA"), "")); r.Code != "connection_unavailable" {
		t.Fatalf("answer: %q", r.Code)
	}
	if st := b.upd(t, id); st.Open == nil || st.Open.Seq != 1 {
		t.Fatalf("closed %+v", st)
	}
	delete(b.h.DownConns, "cA")
	if r := featuretest.Call(b.f, b.h, t1.Add(2*time.Second), "app", "call.update", devUpdate("dev-app", id, 1, UpdateAnswer, "audio", inP("cA"), "")); !r.OK() {
		t.Fatalf("answer after: %q", r.Code)
	}
}
