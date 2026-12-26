package vault

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// sendCalls are the sends whose answer says whether a message was queued:
// the vault's own (an inner id, "" when not), and a feature's through its
// Session (an error).
var sendCalls = map[string]bool{
	"sendTo": true, "sendWith": true, "sealAndQueue": true, "sealAndQueueWake": true,
	"SendToConnection": true, "Send": true, "SendRequest": true, "SendCallSignal": true,
}

// droppedSends lists, by file, function and message type, each send whose
// answer is dropped, and why that is right: what was not queued is not
// lost, or its loss is bounded and named. A new one fails the test until
// it is handled or added here (§7.5, round 6, A3).
var droppedSends = map[string]string{
	"./access.go endAccess device.session.ended":                 "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./access.go hSessionApprove device.session.granted":         "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./access.go hSessionDeny device.session.ended":              "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./access.go holdAs approval.waiting":                        "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./attach.go attSendStatus TypeAttStatus":                    "a photo's status to its sender: without it the sender's photo shows its own outcome by §10.5.1's rule (to confirm with the lead)",
	"./delete.go beginDelete TypeConnectionRemoved":              "a withdrawal during a deletion: not taken, its recipient is marked owed (deliverOwed)",
	"./delete.go beginDelete device.unlinked":                    "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./handshakes.go activate device.paired":                     "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./inbound.go resendCached ?":                                "a cached answer to a retransmission: the sender retransmits again",
	"./inbound.go sendResponseCached ?":                          "a cached answer to a retransmission: the sender retransmits again",
	"./oneapp.go transferScanned device.transfer.pending":        "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./outbox.go notifyApps ?":                                   "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./outbox.go notifyDevicesWith ?":                            "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./push.go pushOutcome TypePushTokenNeeded":                  "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./push.go rotateWakeKey TypePushTokenNeeded":                "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"./statecap.go tellRotation identity.rotate":                 "the vault's rotation: every later rekey and reconnect hs.init carries the chain since the epoch's signer (S8), so the contact learns it there",
	"./tokens.go issueToMarked tokenIssuedType":                  "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"actions/actions.go ConnectionAdded action.offered":          "the offers list, sent whole at each change: the next change sends it again, and an action no longer offered is refused when asked (to confirm with the lead)",
	"actions/actions.go configure action.offered":                "the offers list, sent whole at each change: the next change sends it again, and an action no longer offered is refused when asked (to confirm with the lead)",
	"actions/actions.go sendResult action.result":                "an answer to a contact's request: not queued, the contact's request times out and it asks again",
	"calls/calls.go answerFromPeer call.end":                     "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/calls.go end call.end":                                "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/calls.go endToDevices call.end":                       "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/calls.go glare call.end":                              "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/calls.go ice call.ice":                                "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/calls.go offer call.end":                              "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/calls.go ringing call.ringing":                        "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/calls.go unavailable call.end":                        "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/hold.go EndCallsAnsweredFrom call.end":                "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/hold.go OwnerHoldStarted call.end":                    "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/hold.go endDeviceCalls call.end":                      "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/liveness.go BatchEnd call.end":                        "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/liveness.go keepalive call.end":                       "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/liveness.go ringTimeout call.end":                     "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/permission.go endRingingWith call.end":                "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"calls/update.go updateFromPeer call.update":                 "a call's signal: the peer's call ends by its own liveness and ring timeouts (§10.10)",
	"connauth/connauth.go deny TypeConnAuthResponse":             "an answer to a contact's request: not queued, the contact's request times out and it asks again",
	"credential/credential.go clone credential.alarm":            "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"critical/critical.go answer critical-secret.result":         "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"grants/grants.go dataCatalog grant.catalog.result":          "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"grants/grants.go dataCatalogGet data.catalog":               "an answer to a contact's request: not queued, the contact's request times out and it asks again",
	"grants/grants.go dataFetch data.value":                      "an answer to a contact's request: not queued, the contact's request times out and it asks again",
	"grants/grants.go dataValue grant.value":                     "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"intro/intro.go connect intro.invite":                        "the invitation to a party who accepted: its introduction stays open until its exp, when it closes (to confirm with the lead)",
	"items/profile.go ConnectionAdded ?":                         "the items feature's own sendTo: a contact not told is marked untold and told again",
	"items/profile.go ConnectionRotated ?":                       "the items feature's own sendTo: a contact not told is marked untold and told again",
	"leash/leash.go tell leash.grant.updated":                    "the agent's grant list, sent whole at each change: the next change sends it again (to confirm with the lead)",
	"messaging/messaging.go read message.receipt":                "a read receipt: the message stays delivered on the sender's side; past the quarter receipts are not queued by design (§7.5)",
	"presence/presence.go pongReceived presence.result":          "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"presence/presence.go query presence.result":                 "to an owner device: a device's copy is never refused for room, it goes from memory (sendWith)",
	"vote/cast.go cast connection.authenticate.rotated":          "the chain is read anew each tick and sent before each ballot (sendOwedChain): a lost one is made good by the next",
	"vote/cast.go sendOwedChain connection.authenticate.rotated": "the chain is read anew each tick and sent before each ballot (sendOwedChain): a lost one is made good by the next",
}

// TestNoUnreviewedDroppedSend: every send whose answer is dropped (a
// statement of its own, or assigned to _) is one droppedSends names; and
// each name there is still found.
func TestNoUnreviewedDroppedSend(t *testing.T) {
	var files []string
	for _, pat := range []string{"*.go", "../features/*/*.go"} {
		m, err := filepath.Glob(pat)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	fset := token.NewFileSet()
	seen := map[string]bool{}
	var unreviewed []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			check := func(e ast.Expr) {
				call, ok := e.(*ast.CallExpr)
				if !ok {
					return
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || !sendCalls[sel.Sel.Name] {
					return
				}
				typ := "?"
				for _, a := range call.Args {
					if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						typ, _ = strconv.Unquote(lit.Value)
						break
					}
					if id, ok := a.(*ast.Ident); ok && strings.HasPrefix(id.Name, "Type") || ok && strings.HasSuffix(id.Name, "Type") {
						typ = id.Name
						break
					}
					if s, ok := a.(*ast.SelectorExpr); ok && (strings.HasPrefix(s.Sel.Name, "Type") || strings.HasSuffix(s.Sel.Name, "Type")) {
						typ = s.Sel.Name
						break
					}
				}
				key := filepath.Base(filepath.Dir(name)) + "/" + filepath.Base(name) + " " + fd.Name.Name + " " + typ
				seen[key] = true
				if _, ok := droppedSends[key]; !ok {
					unreviewed = append(unreviewed, key+" ("+fset.Position(call.Pos()).String()+")")
				}
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch s := n.(type) {
				case *ast.ExprStmt:
					check(s.X)
				case *ast.AssignStmt:
					for i, r := range s.Rhs {
						if i < len(s.Lhs) {
							if id, ok := s.Lhs[i].(*ast.Ident); ok && id.Name == "_" {
								check(r)
							}
						}
					}
				}
				return true
			})
		}
	}
	sort.Strings(unreviewed)
	for _, u := range unreviewed {
		t.Errorf("a send's answer dropped, not reviewed: %s", u)
	}
	for k := range droppedSends {
		if !seen[k] {
			t.Errorf("droppedSends names %q, no longer found", k)
		}
	}
}
