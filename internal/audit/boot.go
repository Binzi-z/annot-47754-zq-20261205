package audit

import (
	"fmt"
	"sort"
	"strings"
)

// crashStates enumerates the device states that can actually be recovered for
// each (write order, crash point) pair.  A crash after k writes means exactly
// the first k writes were made durable; anything in flight is lost, so no
// combination outside a prefix is reachable.
func crashStates(m *Model) ([]CrashState, error) {
	var (
		out     []CrashState
		seenKey = map[string]string{}
	)

	// Write orders are not restricted to the input's explicit cuts: the
	// model must consider every permutation of the writes actually in flight,
	// because the incident question is "which of these orders can crash".
	// When an input lists cuts explicitly, those are audited in addition.
	orders := orderedWritePermutations(m)
	if len(m.Cuts) > 0 {
		orders = nil
		for _, c := range m.Cuts {
			orders = append(orders, c)
		}
	}

	for ci, cut := range orders {
		points := []int{}
		if cut.CrashAfter != nil {
			points = append(points, *cut.CrashAfter)
		} else {
			for i := 0; i <= len(cut.Order); i++ {
				points = append(points, i)
			}
		}
		for _, after := range points {
			st := DeviceState{
				Counter:         m.Device.Counter,
				SeenWithdrawals: append([]Withdrawal(nil), m.Device.SeenWithdrawals...),
				Rotation:        append([]int(nil), m.BaseRotation...),
			}
			applied := []string{}
			for i := 0; i < after && i < len(cut.Order); i++ {
				write := cut.Order[i]
				applied = append(applied, write)
				switch write {
				case "counter":
					if m.PendingCounter > st.Counter {
						st.Counter = m.PendingCounter
					}
				case "withdrawal":
					st.SeenWithdrawals = uniqueWithdrawals(append(st.SeenWithdrawals, m.PendingWithdrawals...))
				case "rotation":
					if len(m.PendingRotation) == 2 {
						st.Rotation = append([]int(nil), m.PendingRotation...)
					}
				default:
					return nil, fmt.Errorf("crash cut %q: unknown write %q", cut.Label, write)
				}
			}

			key := st.MetricKey()
			stateID := seenKey[key]
			if stateID == "" {
				stateID = fmt.Sprintf("S%d", len(seenKey))
				seenKey[key] = stateID
			}
			cs := CrashState{
				ID:            stateID,
				CutID:         fmt.Sprintf("cut-%d", ci),
				Order:         append([]string(nil), cut.Order...),
				CrashAfter:    after,
				Boundary:      after == 0 || after == len(cut.Order),
				State:         st,
				AppliedWrites: applied,
			}
			// Same key means the same recoverable state; merge cut labels
			// rather than double-counting it in the verdict.
			merged := false
			for i := range out {
				if out[i].ID == stateID {
					out[i].CutID = out[i].CutID + "+" + cs.CutID
					merged = true
					break
				}
			}
			if !merged {
				out = append(out, cs)
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// orderedWritePermutations generates every order of the writes that are
// actually in flight: the counter, the withdrawal ledger, and the rotation.
// Each order is a possible on-disk sequence; crash points are later generated
// as prefixes.
func orderedWritePermutations(m *Model) []CrashCut {
	writes := []string{}
	if m.PendingCounter > m.Device.Counter {
		writes = append(writes, "counter")
	}
	if len(m.PendingWithdrawals) > 0 {
		writes = append(writes, "withdrawal")
	}
	if len(m.PendingRotation) == 2 && !sameInts(m.Device.Rotation, m.PendingRotation) {
		writes = append(writes, "rotation")
	}
	if len(writes) == 0 {
		return []CrashCut{{Order: []string{}}}
	}

	var perms [][]string
	var permute func(cur, rest []string)
	permute = func(cur, rest []string) {
		if len(rest) == 0 {
			cp := append([]string(nil), cur...)
			perms = append(perms, cp)
			return
		}
		for i := range rest {
			next := append([]string(nil), rest...)
			permute(append(cur, next[i]), append(next[:i], next[i+1:]...))
		}
	}
	permute(nil, writes)

	sort.Slice(perms, func(i, j int) bool { return strings.Join(perms[i], ",") < strings.Join(perms[j], ",") })
	// Deduplicate orders that are identical (they can collapse when a write
	// is in flight but not applicable).
	seen := map[string]bool{}
	out := make([]CrashCut, 0, len(perms))
	for _, p := range perms {
		key := strings.Join(p, ",")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, CrashCut{Order: p, Label: "order[" + key + "]"})
	}
	return out
}

// stateTrust recomputes the root trust set for the state under audit.  The
// global trust already reflects the durable rotation; a recovered state can
// carry a different approved-rotation value when the rotation write was lost.
func (m *Model) stateTrust(state DeviceState) Trust {
	rot := state.Rotation
	approved := len(rot) == 2 && rot[0] != rot[1] &&
		containsInt(m.Roots, rot[0]) && containsInt(m.Roots, rot[1])
	t := Trust{
		DeclaredCurrentRoot: m.DeclaredCurrent,
		RotationApproved:    approved,
	}
	if approved {
		t.EffectiveCurrentRoot = maxInt(rot[0], rot[1])
		t.PreviousRoot = minInt(rot[0], rot[1])
		t.RecoveryRoots = []int{t.PreviousRoot}
	} else {
		// No approval: the machine stays on the original generation and
		// cannot fall back any further.
		t.EffectiveCurrentRoot = m.Roots[0]
		t.NoRecovery = true
	}
	t.NormalRoots = []int{t.EffectiveCurrentRoot}
	return t
}

func (m *Model) bootInState(state DeviceState, mf Manifest) BootResult {
	trust := m.stateTrust(state)
	if !containsInt(m.Roots, mf.Root) {
		return BootResult{ManifestID: mf.ID, Manifest: mf, Reasons: []string{fmt.Sprintf("root %d is not a known generation", mf.Root)}}
	}
	var recovery bool
	if containsInt(trust.NormalRoots, mf.Root) {
		recovery = false
	} else if containsInt(trust.RecoveryRoots, mf.Root) {
		recovery = true
	} else {
		return BootResult{ManifestID: mf.ID, Manifest: mf, Reasons: []string{fmt.Sprintf("root %d is not bootable in this state", mf.Root)}}
	}
	// Per-device recovery records are independent copies of the durable
	// state.  Validate a fleet state the same way as a crash state so the
	// scale run only ever sees genuinely bootable branches.
	return m.bootWithTrust(state, trust, mf, recovery)
}

func (m *Model) bootWithTrust(state DeviceState, trust Trust, mf Manifest, recovery bool) BootResult {
	res := BootResult{ManifestID: mf.ID, Manifest: mf}
	if recovery {
		res.Mode = "recovery"
	} else {
		res.Mode = "normal"
	}
	// Recovery is only allowed when the rotation was approved by both roots;
	// without that there is no "previous generation" to fall back to.
	if recovery && trust.NoRecovery {
		res.Reasons = append(res.Reasons, "no dual-root approved rotation; no previous generation is readable")
		return res
	}
	// The manifest's role follows the root that signed it; a rotation
	// manifest additionally requires the dual-root approval.
	if strings.ToLower(strings.TrimSpace(mf.Kind)) == "rotation" && !trust.RotationApproved {
		res.Reasons = append(res.Reasons, "rotation manifest requires a dual-root approved rotation")
		return res
	}
	if !m.signatureOK(mf, mf.Root) {
		res.Reasons = append(res.Reasons, fmt.Sprintf("manifest %q is not validly signed by root %d", mf.ID, mf.Root))
		return res
	}
	if recovery {
		if mf.Counter > m.BackupCounter || mf.Counter < 0 {
			res.Reasons = append(res.Reasons, fmt.Sprintf("recovery manifest counter %d is outside the backed-up range 0..%d", mf.Counter, m.BackupCounter))
			return res
		}
	} else if mf.Counter < state.Counter {
		res.Reasons = append(res.Reasons, fmt.Sprintf("normal manifest counter %d regresses below durable counter %d", mf.Counter, state.Counter))
		return res
	}
	// Module-level rejections do not sink the whole manifest: a recovery read
	// still boots the remaining modules and simply refuses to restore the
	// blocked ones.  Manifest-level rejections go into Reasons.
	for _, mod := range mf.Modules {
		if mod.Name == "" {
			res.Blocked = append(res.Blocked, mod.Name)
			continue
		}
		if want, ok := m.Hashes[mod.Name]; ok && want != "" && mod.Hash != "" && want != mod.Hash {
			res.Blocked = append(res.Blocked, mod.Name)
			continue
		}
		if w, seen := seenWithdrawal(state.SeenWithdrawals, mod.Name); seen {
			res.Blocked = append(res.Blocked, mod.Name)
			_ = w
			continue
		}
		if m.EnforceFloor {
			if w, found := m.withdrawalFor(mf.Counter, mod.Name); found {
				res.Blocked = append(res.Blocked, mod.Name)
				_ = w
				continue
			}
		}
		res.Released = append(res.Released, mod.Name)
	}
	sort.Strings(res.Released)
	res.Accepted = len(res.Reasons) == 0
	return res
}

func describeReasons(r BootResult) string {
	if r.Accepted {
		return "accepted " + strings.Join(r.Released, ",")
	}
	return strings.Join(r.Reasons, "; ")
}

func sameInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func cloneInts(in []int) []int {
	if len(in) == 0 {
		return nil
	}
	return append([]int(nil), in...)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func (m *Model) signatureOK(mf Manifest, root int) bool {
	if valid, ok := m.SigIndex[sigKey{manifest: mf.ID, root: root}]; ok {
		return valid
	}
	// Without a synthetic signature result, the verifying root must appear
	// among the declared signers; a rotation manifest requires both roots.
	if !containsInt(mf.Signers, root) {
		return false
	}
	if mf.Kind == "rotation" {
		for _, r := range m.ApprovedRotation {
			if !containsInt(mf.Signers, r) {
				return false
			}
		}
	}
	return true
}

func (m *Model) withdrawalFor(counter int, module string) (Withdrawal, bool) {
	best := -1
	for i := range m.Withdrawals {
		w := m.Withdrawals[i]
		if w.Module == module && w.AtCounter <= counter && w.AtCounter > best {
			best = w.AtCounter
		}
	}
	if best < 0 {
		return Withdrawal{}, false
	}
	return Withdrawal{Module: module, AtCounter: best}, true
}
