package leash

import (
	"encoding/json"
	"time"

	"github.com/vettid/vettid-vault/features/itemspec"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// runRefusal is the answer to an item.run the item's settings refuse
// (§10.11): way_not_allowed {ways}, program_not_allowed, env_not_allowed
// {names}, or (0.93.0) cwd_not_allowed {where, path}.
func runRefusal(j itemspec.RunJudgement, w *itemspec.ItemWays) error {
	switch j.Refusal {
	case "way_not_allowed":
		return wayNotAllowed(w)
	case "env_not_allowed":
		return &vault.HandlerError{Code: "env_not_allowed", Body: strictjson.NewBuilder().Raw("names", itemspec.StrList(j.Names)).Bytes()}
	case "cwd_not_allowed":
		return &vault.HandlerError{Code: "cwd_not_allowed", Body: strictjson.NewBuilder().String("where", j.Where).String("path", j.Path).Bytes()}
	}
	return &vault.HandlerError{Code: j.Refusal}
}

// runNote is what a referred item.run was decided under, kept with the
// held request (vault.Session.NoteApproval) and read back when an app
// approves it: the settings' version, the pin situation the approval
// showed (its flags, and the previous pin with program_changed), and
// (0.93.0) the folders entries it showed, for a run with a cwd, inputs or
// an output.
type runNote struct {
	Version        uint64   `json:"version"`
	Flags          []string `json:"flags,omitempty"`
	PreviousSHA256 string   `json:"previous_sha256,omitempty"`
	PreviousPath   string   `json:"previous_path,omitempty"`
	// Folders: the approval carried folders; Cwd and Output the entries.
	Folders bool             `json:"folders,omitempty"`
	Cwd     *itemspec.Folder `json:"cwd,omitempty"`
	Output  *itemspec.Folder `json:"output,omitempty"`
	// (0.101.0) Git and User are the transfer and the entry's user the
	// approval showed; GitPins the transfer pins it showed (git_pins).
	Git     *itemspec.RunGit  `json:"git,omitempty"`
	User    string            `json:"user,omitempty"`
	GitPins []itemspec.GitPin `json:"git_pins,omitempty"`
}

func noteOf(j itemspec.RunJudgement, version uint64) runNote {
	return runNote{Version: version, Flags: j.Flags, PreviousSHA256: j.PreviousSHA256, PreviousPath: j.PreviousPath,
		Folders: j.Folders, Cwd: j.CwdFolder, Output: j.OutputFolder, Git: j.Git, User: j.User, GitPins: j.GitPins}
}

// has reports whether the note's approval showed flag.
func (n runNote) has(flag string) bool {
	for _, f := range n.Flags {
		if f == flag {
			return true
		}
	}
	return false
}

// showsGit reports whether the approval n was held with showed the git
// settings j judges now (§10.11 "Approvals judged again", 0.101.16): the
// same user for a transfer, and the same transfer pins when it carried
// git_pins. A recorded program pin is no change here (shows compares the
// pin flags only when approving records the program pin).
func (n runNote) showsGit(j itemspec.RunJudgement) bool {
	if j.Git != nil && n.User != j.User {
		return false
	}
	if n.has(itemspec.FlagGitPins) {
		if len(n.GitPins) != len(j.GitPins) {
			return false
		}
		for i := range n.GitPins {
			if n.GitPins[i] != j.GitPins[i] {
				return false
			}
		}
	}
	return true
}

// showsFolders reports whether the approval n was held with showed the
// folders entries j matches now: the same entry, path and write, for the
// cwd and for the output (§10.11, 0.93.0: a run whose matched entry
// changed is referred again).
func (n runNote) showsFolders(j itemspec.RunJudgement) bool {
	same := func(a, b *itemspec.Folder) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
	return n.Folders == j.Folders && same(n.Cwd, j.CwdFolder) && same(n.Output, j.OutputFolder)
}

// shows reports whether the approval n was held with showed what j would
// show now: the same flags and the same previous pin.
func (n runNote) shows(j itemspec.RunJudgement) bool {
	if len(n.Flags) != len(j.Flags) || n.PreviousSHA256 != j.PreviousSHA256 || n.PreviousPath != j.PreviousPath {
		return false
	}
	for i := range n.Flags {
		if n.Flags[i] != j.Flags[i] {
			return false
		}
	}
	return true
}

func (n runNote) approval() vault.Approval {
	raw, _ := json.Marshal(n)
	a := vault.Approval{Flags: n.Flags, PreviousSHA256: n.PreviousSHA256, PreviousPath: n.PreviousPath, Note: raw}
	if n.Folders {
		f := vault.ApprovalFolders{Cwd: approvalFolder(n.Cwd), Output: approvalFolder(n.Output)}
		a.Folders = &f
	}
	if n.Git != nil {
		a.Git = &vault.ApprovalGit{Op: n.Git.Op, URL: n.Git.URL, Branch: n.Git.Branch, User: n.User}
	}
	for _, g := range n.GitPins {
		a.GitPins = append(a.GitPins, vault.ApprovalGitPin{Op: g.Op, URL: g.URL, Branch: g.Branch})
	}
	return a
}

func approvalFolder(f *itemspec.Folder) *vault.ApprovalFolder {
	if f == nil {
		return nil
	}
	return &vault.ApprovalFolder{Path: f.Path, Write: f.Write}
}

// holdRun sets what a referred item.run is held with: its flags, the
// previous pin, (0.93.0) the folders entries it matched, and the note.
func holdRun(s *vault.Session, j itemspec.RunJudgement, version uint64) {
	a := noteOf(j, version).approval()
	if len(a.Flags) > 0 {
		s.FlagApproval(a.Flags)
	}
	if a.PreviousSHA256 != "" {
		s.ApprovalPrevious(a.PreviousSHA256, a.PreviousPath)
	}
	if a.Folders != nil {
		s.FoldersApproval(*a.Folders)
	}
	if a.Git != nil || len(a.GitPins) > 0 {
		s.GitApproval(a.Git, a.GitPins)
	}
	s.NoteApproval(a.Note)
}

// itemRun answers an item.run (§10.11) once the policy allowed it, or an
// app approved it. The settings are judged again: a run they now refuse
// gets that refusal, never the value. One allowed at once must still
// need no app (else forbidden: fail secure). For an approved one:
//   - the run's program matches the recorded pin (or the item is
//     unbound): the member approved this run, which needs no new pin; it
//     stands, whatever changed meanwhile;
//   - the run would record a pin, and the approval showed the same flags
//     and previous pin: it stands, and records it (settings unchanged
//     since the decision always come here);
//   - the run would record a pin against another pin than the approval
//     showed (another approval recorded one meanwhile): it is referred
//     again as a new approval, a new referral, refused forbidden past the
//     cap; the value is never sent on the old one;
//   - (0.93.0) the folders entries the run matches now differ from those
//     the approval showed (an entry's write changed): it is referred again
//     the same way. A folder, input or output the settings no longer
//     cover is refused cwd_not_allowed by the judgment itself.
//
// The note's version is what the run was decided under; any change since
// is covered by judging again, so it is not compared.
//
// An approved run flagged program_unrecorded or program_changed records
// its own sha256 and program as the matched entry's pin, raising the
// settings' version, announced and audited as leash.item.changed: only
// from an approval, never from the agent's request alone.
func (f *Feature) itemRun(s *vault.Session, agent string, gs []*Grant, rules []itemspec.AgentRule, r *Request) (json.RawMessage, error) {
	w, ok := f.items.AgentWays(agent, rules, r.ItemID)
	if !ok {
		return nil, errNotFound
	}
	j := f.judgeRun(w, r.Run, agent, ScopeItems, r.ItemID, gs, s.Now())
	if j.Refusal != "" {
		return nil, runRefusal(j, w)
	}
	if !s.Approved() {
		if j.Refer {
			return nil, errForbidden
		}
	} else {
		var n runNote
		if err := json.Unmarshal(s.HeldNote(), &n); err != nil {
			return nil, errForbidden // a held run without its note: never run unseen
		}
		if !n.showsFolders(j) {
			return nil, f.referAgain(s, agent, noteOf(j, w.Version).approval())
		}
		if j.RecordsPin() && !n.shows(j) || !n.showsGit(j) {
			return nil, f.referAgain(s, agent, noteOf(j, w.Version).approval())
		}
		if j.RecordsPin() {
			// The member's approval records the pin even if the field is
			// then gone (the answer below is not_found).
			if err := f.recordPin(s, agent, rules, r, w, j); err != nil {
				return nil, err
			}
			if w, ok = f.items.AgentWays(agent, rules, r.ItemID); !ok {
				return nil, errNotFound
			}
		}
		// (0.101.16) A transfer pin only if the approval showed
		// git_unrecorded, and not with every run asking or 16 pins by now:
		// then it runs once and nothing is recorded.
		if r.Run.Git != nil && n.has(itemspec.FlagGitUnrecorded) && !w.Run.Each &&
			!f.askCovers(agent, ScopeItems, r.ItemID, gs, s.Now()) {
			if err := f.recordGitPin(s, agent, rules, r, w, j); err != nil {
				return nil, err
			}
		}
	}
	value, ok := f.items.AgentFieldValue(agent, rules, r.ItemID, r.FieldID)
	if !ok {
		return nil, errNotFound
	}
	f.note(s, agent, f.agent(s, agent), vault.Activity{Kind: KindRun, Ref: r.ItemID, Feed: true})
	s.CacheResponseAs(runCached(r.ItemID, r.FieldID)) // no value or folders in the response cache (#14595)
	// The value goes last, so that no member written after it can make the
	// builder grow and leave a copy of it behind (the closing brace still
	// can, and the value is a Go string: this narrows, it does not wipe).
	b := strictjson.NewBuilder().String("item_id", r.ItemID).String("field_id", r.FieldID)
	if j.Folders {
		b = b.Raw("folders", answerFolders(j))
	}
	if j.Git != nil {
		// (0.101.0) the transfer as the vault judged it, and the user.
		b = b.Raw("git", strictjson.NewBuilder().String("op", j.Git.Op).String("url", j.Git.URL).String("branch", j.Git.Branch).
			String("user", j.User).Bytes())
	}
	return b.String("value", value).Bytes(), nil
}

// answerFolders is an item.run answer's folders (§10.11, 0.100.31): the
// folders entries the run's cwd and output matched, {path, write} each,
// from the judgment the answer is given on; an approved run's are those
// its approval showed (showsFolders). {} for a run with inputs only. The
// connector decides on it where the program runs and whether it may
// write, not on its catalog, which can be older than the approval, or
// lack an item whose last use this run spent.
func answerFolders(j itemspec.RunJudgement) json.RawMessage {
	entry := func(f *itemspec.Folder) json.RawMessage {
		return strictjson.NewBuilder().String("path", f.Path).Bool("write", f.Write).Bytes()
	}
	b := strictjson.NewBuilder()
	if j.CwdFolder != nil {
		b = b.Raw("cwd", entry(j.CwdFolder))
	}
	if j.OutputFolder != nil {
		b = b.Raw("output", entry(j.OutputFolder))
	}
	return b.Bytes()
}

// recordGitPin records the approved transfer as a pin of the matched git
// entry (0.101.0): {op, url, branch} with the run's exact branch, only if
// the entry still has the same program and the run's sha256 is its pin
// now; a pin equal to one there, or a 17th, is not added.
func (f *Feature) recordGitPin(s *vault.Session, agent string, rules []itemspec.AgentRule, r *Request, w *itemspec.ItemWays, j itemspec.RunJudgement) error {
	e, ok := itemspec.MatchProgram(w.Run.Programs, r.Run.Program)
	if !ok || e.Program != j.Entry.Program || e.SHA256 != r.Run.SHA256 {
		return nil // the program changed meanwhile: it runs, nothing recorded
	}
	next, ok := itemspec.WithGitPin(w, e.Program, itemspec.GitPin{Op: r.Run.Git.Op, URL: r.Run.Git.URL, Branch: r.Run.Git.Branch})
	if !ok {
		return nil
	}
	next.Version = w.Version + 1
	next.Updated = s.Now().UTC().Truncate(time.Millisecond)
	if !f.items.AgentSetWays(agent, rules, r.ItemID, next) {
		return errNotFound
	}
	s.SyncEvent("leash.item.changed", strictjson.NewBuilder().String("agent_id", agent).String("item_id", r.ItemID).
		Uint("version", next.Version).Bytes())
	s.Record(vault.Activity{Kind: "leash.item.changed", DeviceID: agent, Ref: r.ItemID, Audit: true})
	return nil
}

// recordPin records the approved run's sha256 and program as the matched
// entry's pin (§10.11, 0.85.3).
func (f *Feature) recordPin(s *vault.Session, agent string, rules []itemspec.AgentRule, r *Request, w *itemspec.ItemWays, j itemspec.RunJudgement) error {
	next, ok := itemspec.WithPin(w, j.Entry.Program, r.Run.SHA256, r.Run.Program)
	if !ok {
		return errForbidden
	}
	if !f.gitTransfers {
		// (0.101.16) Transfers off: the member approved a new program pin
		// without seeing the entry's transfer pins, which rest on the old
		// one. They go; each place is approved anew once transfers are on.
		// The user stays: every approval shows it.
		for i := range next.Run.Programs {
			if next.Run.Programs[i].Program == j.Entry.Program {
				next.Run.Programs[i].Git = nil
			}
		}
	}
	next.Version = w.Version + 1
	next.Updated = s.Now().UTC().Truncate(time.Millisecond)
	if !f.items.AgentSetWays(agent, rules, r.ItemID, next) {
		return errNotFound
	}
	s.SyncEvent("leash.item.changed", strictjson.NewBuilder().String("agent_id", agent).String("item_id", r.ItemID).
		Uint("version", next.Version).Bytes())
	s.Record(vault.Activity{Kind: "leash.item.changed", DeviceID: agent, Ref: r.ItemID, Audit: true})
	return nil
}

// referAgain refers an approved agent request again as a new approval
// held with a (vault.ReferAgain). It is a new referral: past the cap it
// is throttled as in AgentDecision (referrals_limited once, a throttled
// refusal counted) and answered forbidden. It is counted before the
// runtime holds it; should the hold be refused (limit), the count errs
// towards the cap.
func (f *Feature) referAgain(s *vault.Session, agent string, a vault.Approval) error {
	st := f.agent(s, agent)
	if st.Referred >= MaxReferralsPerHour {
		if !st.RefLimited {
			st.RefLimited = true
			s.Record(vault.Activity{Kind: "leash.referrals_limited", DeviceID: agent, Audit: true, Feed: true, Priority: "high"})
		}
		f.refuse(s, agent, st, KindThrottled, ScopeItems)
		return errForbidden
	}
	st.Referred++
	return vault.ReferAgain(a)
}
