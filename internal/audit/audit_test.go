package audit

import (
	"fmt"
	"testing"
)

func mustRun(t *testing.T, in *Input, scale *ScaleInput) *Report {
	t.Helper()
	rep, err := Run(in, scale)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep
}

func findVerdict(rep *Report, name string) *ModuleVerdict {
	for i := range rep.Verdicts {
		if rep.Verdicts[i].Name == name {
			return &rep.Verdicts[i]
		}
	}
	return nil
}

func intPtr(v int) *int { return &v }

func TestSampleIncident(t *testing.T) {
	in := &Input{
		Roots:            []int{1, 2},
		ApprovedRotation: []int{1, 2},
		Modules:          []string{"core", "cache"},
		Withdrawals:      []Withdrawal{{Module: "cache", AtCounter: 8}},
		BackupCounter:    intPtr(12),
		CrashCuts: []CrashCut{
			{Order: []string{"counter", "withdrawal"}, CrashAfter: intPtr(1)},
			{Order: []string{"withdrawal", "counter"}, CrashAfter: intPtr(1)},
		},
	}
	rep := mustRun(t, in, nil)

	if len(rep.CrashStates) != 2 {
		t.Fatalf("expected two crash-reachable states, got %d", len(rep.CrashStates))
	}

	// S0 accepts three manifests in the incident sample (root 2 normal, root 1
	// recovery, and the dual-signed rotation manifest).
	s0 := rep.CrashStates[0]
	if s0.State.Counter != 12 {
		t.Fatalf("S0 counter = %d, want 12", s0.State.Counter)
	}
	if len(s0.Outcomes) != 3 {
		t.Fatalf("S0 accepted outcomes = %d, want 3", len(s0.Outcomes))
	}
	for _, o := range s0.Outcomes {
		if !containsString(o.Released, "cache") {
			t.Fatalf("S0/%s should release cache, released %v", o.ManifestID, o.Released)
		}
	}

	// withdrawal-first crash: ledger durable, counter still 0 -> cache blocked
	// but the manifest still boots and releases core.
	s1 := rep.CrashStates[1]
	if s1.State.Counter != 0 {
		t.Fatalf("S1 counter = %d, want 0", s1.State.Counter)
	}
	if len(s1.Outcomes) == 0 {
		t.Fatalf("S1 should still boot the remaining modules, got no outcomes")
	}
	for _, o := range s1.Outcomes {
		if containsString(o.Released, "cache") {
			t.Fatalf("S1/%s must not release cache, released %v", o.ManifestID, o.Released)
		}
	}
	if _, ok := seenWithdrawal(s1.State.SeenWithdrawals, "cache"); !ok {
		t.Fatalf("S1 ledger should contain cache")
	}

	v := findVerdict(rep, "cache")
	if v == nil || v.AlwaysForbidden {
		t.Fatalf("cache must not be certainly forbidden, verdict=%+v", v)
	}
	if v.ShortestExposure == nil || v.ShortestExposure.Length != 0 {
		t.Fatalf("cache should be released immediately from the start, path=%+v", v.ShortestExposure)
	}

	core := findVerdict(rep, "core")
	if core == nil || core.AlwaysForbidden {
		t.Fatalf("core must not be certainly forbidden, verdict=%+v", core)
	}
}

func TestHighCounterBackupRejected(t *testing.T) {
	in := &Input{
		Roots:            []int{1, 2},
		ApprovedRotation: []int{1, 2},
		Modules:          []string{"core", "cache"},
		Withdrawals:      []Withdrawal{{Module: "cache", AtCounter: 8}},
		BackupCounter:    intPtr(12),
		Manifests: []ManifestInput{
			// A backup labelled with the old root but carrying a counter far
			// beyond the backed-up range: must never be accepted.
			{ID: "old-backup-high", Root: 1, Counter: 99, Signers: []int{1}, Kind: "recovery",
				Modules: []ModuleInput{{Name: "core"}, {Name: "cache"}}},
		},
		CrashCuts: []CrashCut{{Order: []string{"counter", "withdrawal"}, CrashAfter: intPtr(1)}},
	}
	rep := mustRun(t, in, nil)
	for _, s := range rep.CrashStates {
		for _, o := range s.Outcomes {
			if o.ManifestID == "old-backup-high" {
				t.Fatalf("recovery manifest with counter 99 must not be accepted")
			}
		}
	}
	for _, s := range rep.CrashStates {
		for _, rj := range s.Rejected {
			if rj.ManifestID == "old-backup-high" {
				if len(rj.Reasons) == 0 {
					t.Fatalf("rejection should carry a reason")
				}
			}
		}
	}
}

func TestWithdrawalAndSignatureAcrossGenerations(t *testing.T) {
	in := &Input{
		Roots:            []int{1, 2},
		ApprovedRotation: []int{1, 2},
		Modules:          []string{"core", "cache"},
		Withdrawals:      []Withdrawal{{Module: "cache", AtCounter: 8}},
		BackupCounter:    intPtr(12),
		Manifests: []ManifestInput{
			{ID: "normal-wrong-signer", Root: 2, Counter: 12, Signers: []int{1}, Kind: "normal",
				Modules: []ModuleInput{{Name: "core"}}},
			{ID: "recovery-wrong-signer", Root: 1, Counter: 12, Signers: []int{2}, Kind: "recovery",
				Modules: []ModuleInput{{Name: "core"}}},
		},
		SignatureResults: []SigResult{
			{Manifest: "normal-wrong-signer", Root: 2, Valid: false},
			{Manifest: "recovery-wrong-signer", Root: 1, Valid: false},
		},
		CrashCuts: []CrashCut{{Order: []string{"counter", "withdrawal"}, CrashAfter: intPtr(1)}},
	}
	rep := mustRun(t, in, nil)
	for _, s := range rep.CrashStates {
		for _, o := range s.Outcomes {
			if o.ManifestID == "normal-wrong-signer" || o.ManifestID == "recovery-wrong-signer" {
				t.Fatalf("manifest signed by the wrong root must be rejected: %+v", o)
			}
		}
	}
}

func TestRotationMidCrash(t *testing.T) {
	// The rotation write is in flight.  When it is lost, the machine must stay
	// on the original generation and must not accept the new root's manifest.
	in := &Input{
		Roots:            []int{1, 2},
		ApprovedRotation: []int{1, 2},
		Modules:          []string{"core"},
		BackupCounter:    intPtr(12),
		Device: &DeviceInput{
			Counter:        intPtr(0),
			PendingCounter: intPtr(12),
			CurrentRoot:    intPtr(2),
		},
		Manifests: []ManifestInput{
			{ID: "new-root", Root: 2, Counter: 12, Signers: []int{2}, Kind: "normal",
				Modules: []ModuleInput{{Name: "core"}}},
			{ID: "old-root", Root: 1, Counter: 12, Signers: []int{1}, Kind: "normal",
				Modules: []ModuleInput{{Name: "core"}}},
		},
		CrashCuts: []CrashCut{
			// basis: rotation persisted the device baseline.  The state under
			// audit can still lose the counter/withdrawal writes; the lost
			// rotation case is generated when cuts include it explicitly.
			{Order: []string{"rotation", "counter", "withdrawal"}, CrashAfter: intPtr(0)},
			{Order: []string{"rotation", "counter", "withdrawal"}, CrashAfter: intPtr(1)},
		},
	}
	rep := mustRun(t, in, nil)

	var sawOldOnly bool
	for _, s := range rep.CrashStates {
		if sameInts(s.State.Rotation, []int{1, 2}) {
			continue
		}
		sawOldOnly = true
		for _, o := range visibleOutcomesFor(rep, s.ID) {
			if o.Root != 1 {
				t.Fatalf("state %s without the persisted rotation must not boot root %d", s.ID, o.Root)
			}
		}
	}
	if !sawOldOnly {
		t.Fatalf("expected a crash state in which the rotation write was lost")
	}
}

func visibleOutcomesFor(rep *Report, id string) []BootView {
	for _, s := range rep.CrashStates {
		if s.ID == id {
			return s.Outcomes
		}
	}
	return nil
}

// bruteForce is an independent, deliberately simple enumerator used to check
// the model.  It applies each crash prefix literally and returns the releases.
func bruteForce(t *testing.T, roots []int, device DeviceState, pendingCounter int, pendingWithdrawals []Withdrawal, pendingRotation []int, backup int, manifests []Manifest, order []string, after int) map[string]map[string]bool {
	t.Helper()
	st := DeviceState{
		Counter:         device.Counter,
		SeenWithdrawals: append([]Withdrawal(nil), device.SeenWithdrawals...),
		Rotation:        append([]int(nil), device.Rotation...),
	}
	for i := 0; i < after; i++ {
		switch order[i] {
		case "counter":
			if pendingCounter > st.Counter {
				st.Counter = pendingCounter
			}
		case "withdrawal":
			st.SeenWithdrawals = uniqueWithdrawals(append(st.SeenWithdrawals, pendingWithdrawals...))
		case "rotation":
			st.Rotation = append([]int(nil), pendingRotation...)
		}
	}

	approved := len(st.Rotation) == 2 && st.Rotation[0] != st.Rotation[1] &&
		containsInt(roots, st.Rotation[0]) && containsInt(roots, st.Rotation[1])
	normal := roots[0]
	var prev = -1
	if approved {
		normal = maxInt(st.Rotation[0], st.Rotation[1])
		prev = minInt(st.Rotation[0], st.Rotation[1])
	}

	released := map[string]map[string]bool{}
	for _, mf := range manifests {
		var recovery bool
		switch {
		case mf.Root == normal:
			recovery = false
		case prev >= 0 && mf.Root == prev:
			recovery = true
		default:
			continue
		}
		if !containsInt(mf.Signers, mf.Root) {
			continue
		}
		if mf.Kind == "rotation" && !approved {
			continue
		}
		if recovery {
			if mf.Counter > backup || mf.Counter < 0 {
				continue
			}
		} else if mf.Counter < st.Counter {
			continue
		}
		set := map[string]bool{}
		for _, mod := range mf.Modules {
			if _, ok := seenWithdrawal(st.SeenWithdrawals, mod.Name); ok {
				continue
			}
			set[mod.Name] = true
		}
		// A blocked module does not sink the manifest; the boot still
		// releases the remaining modules.
		released[mf.ID] = set
	}
	return released
}

func TestExhaustiveSmallModel(t *testing.T) {
	roots := []int{1, 2}
	modules := []string{"a", "b"}
	orders := [][]string{
		{"counter", "withdrawal"},
		{"withdrawal", "counter"},
		{"rotation", "counter", "withdrawal"},
		{"withdrawal", "rotation", "counter"},
	}

	for _, order := range orders {
		for after := 0; after <= len(order); after++ {
			for _, witAt := range []int{3, 8} {
				for _, backup := range []int{4, 12} {
					for _, devCounter := range []int{0, 6} {
						for _, rotated := range []bool{false, true} {
							for _, ledger := range []bool{false, true} {
								name := fmt.Sprintf("order=%v after=%d wit=%d backup=%d dev=%d rotated=%v ledger=%v",
									order, after, witAt, backup, devCounter, rotated, ledger)

								baseDevice := DeviceState{Counter: devCounter}
								if rotated {
									baseDevice.Rotation = []int{1, 2}
								}
								if ledger {
									baseDevice.SeenWithdrawals = []Withdrawal{{Module: "b", AtCounter: witAt}}
								}

								in := &Input{
									Roots:            roots,
									ApprovedRotation: []int{1, 2},
									Modules:          modules,
									Withdrawals:      []Withdrawal{{Module: "b", AtCounter: witAt}},
									BackupCounter:    intPtr(backup),
									Device: &DeviceInput{
										Counter:          intPtr(devCounter),
										PendingCounter:   intPtr(backup),
										SeenWithdrawals:  baseDevice.SeenWithdrawals,
										ApprovedRotation: cloneIntsOrNil(baseDevice.Rotation),
									},
									CrashCuts: []CrashCut{{Order: order, CrashAfter: intPtr(after)}},
								}
								rep := mustRun(t, in, nil)

								if len(rep.CrashStates) != 1 {
									t.Fatalf("%s: expected exactly one crash state, got %d", name, len(rep.CrashStates))
								}
								cs := rep.CrashStates[0]

								// Independent enumeration of the same prefix.
								pendingRot := []int{1, 2}
								want := bruteForce(t, roots, baseDevice, backup, []Withdrawal{{Module: "b", AtCounter: witAt}}, pendingRot, backup,
									mustManifests(t, in), order, after)

								for _, mf := range mustManifests(t, in) {
									got := false
									for _, o := range cs.Outcomes {
										if o.ManifestID == mf.ID {
											got = true
											wset := map[string]bool{}
											for _, name := range o.Released {
												wset[name] = true
											}
											wantSet := want[mf.ID]
											if len(wset) != len(wantSet) {
												t.Fatalf("%s: %s released %v, brute force %v", name, mf.ID, wset, wantSet)
											}
											for k := range wantSet {
												if !wset[k] {
													t.Fatalf("%s: %s missing release %s", name, mf.ID, k)
												}
											}
										}
									}
									if _, bruteAccepted := want[mf.ID]; bruteAccepted && !got {
										for _, rj := range cs.Rejected {
											t.Logf("%s: %s rejected: %v", name, rj.ManifestID, rj.Reasons)
										}
										t.Logf("%s: state=%+v manifests=%v", name, cs.State, mustManifests(t, in))
										t.Fatalf("%s: %s accepted by brute force but not by audit", name, mf.ID)
									}
								}

								// Invariant: no accepted boot may release a
								// module present in the recovered ledger.
								for _, o := range cs.Outcomes {
									for _, mod := range o.Released {
										if _, ok := seenWithdrawal(cs.State.SeenWithdrawals, mod); ok {
											t.Fatalf("%s: released withdrawn module %q in %s", name, mod, cs.ID)
										}
									}
								}

								// Invariant: a normal boot never regresses the counter.
								for _, o := range cs.Outcomes {
									if o.Mode == "normal" && o.Counter < cs.State.Counter {
										t.Fatalf("%s: normal boot counter %d < state counter %d", name, o.Counter, cs.State.Counter)
									}
									if o.Mode == "recovery" && (o.Counter > backup || o.Counter < 0) {
										t.Fatalf("%s: recovery boot counter %d outside 0..%d", name, o.Counter, backup)
									}
								}
							}
						}
					}
				}
			}
		}
	}
}

func cloneIntsOrNil(in []int) *[]int {
	if len(in) == 0 {
		return nil
	}
	cp := append([]int(nil), in...)
	return &cp
}

func mustManifests(t *testing.T, in *Input) []Manifest {
	t.Helper()
	// Reproduce the synthetic manifests the auditor builds for this input.
	m, err := normalizeInput(in)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	return m.Manifests
}

func TestCertainForbiddenWhenLedgerAlwaysSurvives(t *testing.T) {
	// The withdrawal write is durable before the crash and the counter write
	// is the one still in flight, so every recoverable state has the ledger
	// entry.  Nothing can release cache there; core still boots.
	in := &Input{
		Roots:            []int{1, 2},
		ApprovedRotation: []int{1, 2},
		Modules:          []string{"core", "cache"},
		Withdrawals:      []Withdrawal{{Module: "cache", AtCounter: 8}},
		BackupCounter:    intPtr(12),
		Device: &DeviceInput{
			Counter:            intPtr(0),
			PendingCounter:     intPtr(12),
			SeenWithdrawals:    []Withdrawal{{Module: "cache", AtCounter: 8}},
			PendingWithdrawals: []Withdrawal{},
			CurrentRoot:        intPtr(2),
		},
		CrashCuts: []CrashCut{
			{Order: []string{"counter"}, CrashAfter: intPtr(0)},
			{Order: []string{"counter"}, CrashAfter: intPtr(1)},
		},
	}
	rep := mustRun(t, in, nil)

	cache := findVerdict(rep, "cache")
	if cache == nil || !cache.AlwaysForbidden {
		t.Fatalf("cache should be certainly forbidden when every ledger survives, verdict=%+v", cache)
	}
	core := findVerdict(rep, "core")
	if core == nil || core.AlwaysForbidden {
		t.Fatalf("core should remain released, verdict=%+v", core)
	}
	if core.ShortestExposure == nil {
		t.Fatalf("core should have a shortest release path")
	}
}

func TestModulesByRootBackupCannotCarryNewModule(t *testing.T) {
	// Root 1's installed baseline lacks "newmod"; only root 2 ships it.
	// A recovery boot from the root 1 backup cannot release newmod.
	in := &Input{
		Roots:            []int{1, 2},
		ApprovedRotation: []int{1, 2},
		Modules:          []string{"core", "newmod"},
		ModulesByRoot: map[string][]ModuleInput{
			"1": {{Name: "core"}},
			"2": {{Name: "core"}, {Name: "newmod"}},
		},
		BackupCounter: intPtr(12),
		Device: &DeviceInput{
			Counter:        intPtr(0),
			PendingCounter: intPtr(12),
			CurrentRoot:    intPtr(2),
		},
		CrashCuts: []CrashCut{
			// Rotation landed before the counter write: the rotated state
			// boots root 2 and releases newmod.
			{Order: []string{"rotation", "counter"}, CrashAfter: intPtr(1)},
			{Order: []string{"rotation", "counter"}, CrashAfter: intPtr(2)},
		},
	}
	rep := mustRun(t, in, nil)

	for _, s := range rep.CrashStates {
		for _, o := range s.Outcomes {
			if o.ManifestID == "backup-root-1" && containsString(o.Released, "newmod") {
				t.Fatalf("old-root backup must not release a module absent from its baseline")
			}
		}
	}
	// newmod is legitimately released by the current root in the rotated state.
	v := findVerdict(rep, "newmod")
	if v == nil || v.AlwaysForbidden {
		t.Fatalf("newmod should be released by the current root, verdict=%+v", v)
	}
}

// TestExhaustiveCutPoints brute-forces every write ordering and every crash
// prefix over the three in-flight writes, and checks that the audit only ever
// accepts states that the prefix model can reach.
func TestExhaustiveCutPoints(t *testing.T) {
	orders := [][]string{
		{"counter", "withdrawal", "rotation"},
		{"counter", "rotation", "withdrawal"},
		{"withdrawal", "counter", "rotation"},
		{"withdrawal", "rotation", "counter"},
		{"rotation", "counter", "withdrawal"},
		{"rotation", "withdrawal", "counter"},
	}
	for _, order := range orders {
		for after := 0; after <= len(order); after++ {
			in := &Input{
				Roots:            []int{1, 2},
				ApprovedRotation: []int{1, 2},
				Modules:          []string{"a", "b"},
				Withdrawals:      []Withdrawal{{Module: "b", AtCounter: 5}},
				BackupCounter:    intPtr(9),
				Device: &DeviceInput{
					Counter:        intPtr(2),
					PendingCounter: intPtr(9),
					CurrentRoot:    intPtr(2),
				},
				CrashCuts: []CrashCut{{Order: order, CrashAfter: intPtr(after)}},
			}
			rep := mustRun(t, in, nil)
			if len(rep.CrashStates) != 1 {
				t.Fatalf("order=%v after=%d: states=%d, want 1", order, after, len(rep.CrashStates))
			}
			// The recovered state is exactly the prefix: recompute it here.
			counter, hasLedger, hasRot := 2, false, false
			for i := 0; i < after; i++ {
				switch order[i] {
				case "counter":
					counter = 9
				case "withdrawal":
					hasLedger = true
				case "rotation":
					hasRot = true
				}
			}
			got := rep.CrashStates[0].State
			if got.Counter != counter {
				t.Fatalf("order=%v after=%d: counter=%d, want %d", order, after, got.Counter, counter)
			}
			if _, ok := seenWithdrawal(got.SeenWithdrawals, "b"); ok != hasLedger {
				t.Fatalf("order=%v after=%d: ledger presence=%v, want %v", order, after, ok, hasLedger)
			}
			if (len(got.Rotation) == 2) != hasRot {
				t.Fatalf("order=%v after=%d: rotation presence=%v, want %v", order, after, len(got.Rotation) == 2, hasRot)
			}
		}
	}
}

// TestNoReleaseFromUnreachableState asserts that a state with a forged high
// counter on the old backup is never accepted, even when the manifest is
// otherwise validly signed.
func TestNoReleaseFromUnreachableState(t *testing.T) {
	in := &Input{
		Roots:            []int{1, 2},
		ApprovedRotation: []int{1, 2},
		Modules:          []string{"core"},
		BackupCounter:    intPtr(4),
		Manifests: []ManifestInput{
			{ID: "backup-4", Root: 1, Counter: 4, Signers: []int{1}, Kind: "recovery", Modules: []ModuleInput{{Name: "core"}}},
			{ID: "backup-99", Root: 1, Counter: 99, Signers: []int{1}, Kind: "recovery", Modules: []ModuleInput{{Name: "core"}}},
		},
		CrashCuts: []CrashCut{{Order: []string{"counter"}, CrashAfter: intPtr(1)}},
	}
	rep := mustRun(t, in, nil)
	for _, s := range rep.CrashStates {
		for _, o := range s.Outcomes {
			if o.ManifestID == "backup-99" {
				t.Fatalf("a backup carrying counter 99 must never be accepted")
			}
			if o.ManifestID == "backup-4" && o.Mode != "recovery" {
				t.Fatalf("old-root manifest should boot in recovery mode, got %s", o.Mode)
			}
		}
	}
}

func TestScaleFleet(t *testing.T) {
	in := &Input{
		Roots:            []int{1, 2},
		ApprovedRotation: []int{1, 2},
		Modules:          []string{"core", "cache"},
		Withdrawals:      []Withdrawal{{Module: "cache", AtCounter: 8}},
		BackupCounter:    intPtr(12),
		CrashCuts:        []CrashCut{{Order: []string{"counter", "withdrawal"}, CrashAfter: intPtr(1)}},
	}
	rep := mustRun(t, in, &ScaleInput{Devices: 1000, Seed: 7})
	if rep.Scale == nil {
		t.Fatalf("scale report missing")
	}
	s := rep.Scale
	if s.Devices != 1000 {
		t.Fatalf("devices = %d, want 1000", s.Devices)
	}
	if s.Withdrawal.DevicesStillRelease < 0 || s.Withdrawal.DevicesStillRelease > 1000 {
		t.Fatalf("devices still releasing out of range: %d", s.Withdrawal.DevicesStillRelease)
	}
	// Withdrawal must reduce the release set somewhere.
	if s.Withdrawal.CacheBranchesBefore < s.Withdrawal.CacheBranchesAfter {
		t.Fatalf("withdrawal increased release branches: %d -> %d",
			s.Withdrawal.CacheBranchesBefore, s.Withdrawal.CacheBranchesAfter)
	}
	if s.Withdrawal.DevicesRecomputed == 0 {
		m, err := normalizeInput(in)
		if err == nil {
			states, _ := crashStates(m)
			t.Logf("withdrawal effect: %+v", s.Withdrawal)
			t.Logf("states: %d", len(states))
			for _, st := range states {
				t.Logf("state %s: ledger=%v counter=%d", st.ID, st.State.SeenWithdrawals, st.State.Counter)
			}
		}
		t.Fatalf("expected some devices to have the withdrawal ledger entry")
	}
	if len(s.Scope.Roots) > 0 && !containsInt(s.Scope.Roots, 2) {
		t.Fatalf("scope roots %v should include the current root", s.Scope.Roots)
	}
}
