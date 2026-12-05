package audit

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Model is the normalized, deterministic view of an Input.  Everything the
// auditor reasons about is derived here so that the crash-state enumeration,
// boot verification and path search all share one representation.
type Model struct {
	Roots            []int
	DeclaredCurrent  int
	ApprovedRotation []int
	RotationApproved bool
	Trust            Trust

	Modules []string
	Hashes  map[string]string
	// ModulesByRoot holds the per-generation installed module lists.
	ModulesByRoot map[int][]ModuleInput
	Withdrawals   []Withdrawal

	BackupCounter int

	Device             DeviceState
	PendingCounter     int
	PendingWithdrawals []Withdrawal
	PendingRotation    []int
	BaseRotation       []int

	Manifests []Manifest
	SigIndex  map[sigKey]bool

	Cuts []CrashCut

	EnforceFloor bool
	SigIgnored   bool
	// NoRecovery means the declared rotation was never approved, so the
	// machine has no previous generation it is allowed to fall back to.
	NoRecovery bool

	Warnings []string
}

type sigKey struct {
	manifest string
	root     int
}

func normalizeInput(in *Input) (*Model, error) {
	m := &Model{
		Hashes:       map[string]string{},
		SigIndex:     map[sigKey]bool{},
		Warnings:     nil,
		EnforceFloor: in.EnforceWithdrawalFloor,
	}

	// Roots -------------------------------------------------------------
	m.Roots = uniqueInts(in.Roots)
	if len(m.Roots) == 0 {
		return nil, fmt.Errorf("at least one root generation is required")
	}
	m.DeclaredCurrent = m.Roots[len(m.Roots)-1]
	if in.CurrentRoot != nil {
		m.DeclaredCurrent = *in.CurrentRoot
		if !containsInt(m.Roots, m.DeclaredCurrent) {
			m.Warnings = append(m.Warnings, fmt.Sprintf("currentRoot %d is not listed in roots; added", m.DeclaredCurrent))
			m.Roots = uniqueInts(append(m.Roots, m.DeclaredCurrent))
		}
	}

	// Approved rotation ---------------------------------------------------
	rot := uniqueInts(in.ApprovedRotation)
	if len(rot) != 0 && len(rot) != 2 {
		return nil, fmt.Errorf("approvedRotation must contain exactly two root generations, got %v", in.ApprovedRotation)
	}
	for _, r := range rot {
		if !containsInt(m.Roots, r) {
			m.Warnings = append(m.Warnings, fmt.Sprintf("approvedRotation root %d is not listed in roots", r))
		}
	}
	if len(rot) == 2 && rot[0] == rot[1] {
		return nil, fmt.Errorf("approvedRotation must name two distinct roots, got %v", rot)
	}
	m.ApprovedRotation = rot

	// Modules and hashes --------------------------------------------------
	modSet := map[string]bool{}
	for _, name := range in.Modules {
		if name == "" {
			return nil, fmt.Errorf("module name must not be empty")
		}
		modSet[name] = true
	}
	for name, h := range in.Hashes {
		modSet[name] = true
		m.Hashes[name] = h
	}

	// Withdrawals ---------------------------------------------------------
	ws := make([]Withdrawal, 0, len(in.Withdrawals))
	for _, w := range in.Withdrawals {
		if w.Module == "" {
			return nil, fmt.Errorf("withdrawal has empty module")
		}
		if w.AtCounter < 0 {
			return nil, fmt.Errorf("withdrawal for %q has negative counter %d", w.Module, w.AtCounter)
		}
		modSet[w.Module] = true
		ws = append(ws, w)
	}
	// Per-root installed baselines.
	if len(in.ModulesByRoot) > 0 {
		m.ModulesByRoot = map[int][]ModuleInput{}
		for key, mods := range in.ModulesByRoot {
			root, err := strconv.Atoi(key)
			if err != nil {
				return nil, fmt.Errorf("modulesByRoot key %q is not a root generation", key)
			}
			m.ModulesByRoot[root] = mods
			for _, mod := range mods {
				if mod.Name == "" {
					return nil, fmt.Errorf("modulesByRoot[%d] has an empty module name", root)
				}
				modSet[mod.Name] = true
				if mod.Hash != "" {
					m.Hashes[mod.Name] = mod.Hash
				}
			}
		}
	}
	m.Modules = make([]string, 0, len(modSet))
	for name := range modSet {
		m.Modules = append(m.Modules, name)
	}
	sort.Strings(m.Modules)
	m.Withdrawals = uniqueWithdrawals(ws)

	// Device baseline -----------------------------------------------------
	m.Device = DeviceState{Counter: 0}
	seen := []Withdrawal{}
	pendingCounter := 0
	pendingWithdrawals := m.Withdrawals
	// With no device record, assume the declared rotation is already
	// durable (as in the sample).  A device record with no approvedRotation
	// means the rotation write has not landed on that machine yet.
	baseRotation := append([]int(nil), m.ApprovedRotation...)

	if d := in.Device; d != nil {
		if d.Counter != nil {
			m.Device.Counter = *d.Counter
		}
		seen = d.SeenWithdrawals
		if len(d.PendingWithdrawals) != 0 {
			pendingWithdrawals = uniqueWithdrawals(d.PendingWithdrawals)
		}
		if d.PendingCounter != nil {
			pendingCounter = *d.PendingCounter
		}
		if d.CurrentRoot != nil {
			m.Device.CurrentRoot = *d.CurrentRoot
		}
		if d.ApprovedRotation != nil {
			baseRotation = uniqueInts(*d.ApprovedRotation)
		} else {
			baseRotation = nil
		}
	}
	if m.Device.Counter < 0 {
		return nil, fmt.Errorf("device counter must not be negative")
	}
	m.Device.SeenWithdrawals = uniqueWithdrawals(seen)
	m.PendingCounter = pendingCounter
	// A pending counter at or below the durable one is a no-op write.
	if m.PendingCounter < m.Device.Counter {
		m.Warnings = append(m.Warnings, fmt.Sprintf("pendingCounter %d is below the durable counter %d; the counter write will not regress", m.PendingCounter, m.Device.Counter))
	}
	m.PendingWithdrawals = pendingWithdrawals
	m.BaseRotation = baseRotation
	m.Device.Rotation = append([]int(nil), baseRotation...)
	m.PendingRotation = append([]int(nil), m.ApprovedRotation...)

	m.BackupCounter = maxInt(m.Device.Counter, m.PendingCounter)
	if in.BackupCounter != nil {
		m.BackupCounter = *in.BackupCounter
	}
	if m.BackupCounter < 0 {
		return nil, fmt.Errorf("backupCounter must not be negative")
	}
	if in.Device == nil || in.Device.PendingCounter == nil {
		// With no explicit in-flight counter, the sample convention is that
		// the counter write carries the backup image's counter.
		m.PendingCounter = m.BackupCounter
	}

	// Trust ---------------------------------------------------------------
	m.recomputeTrust()

	// Manifests -----------------------------------------------------------
	m.Manifests = normalizeManifests(in.Manifests)
	if len(m.Manifests) == 0 {
		m.Manifests = synthesizeManifests(m)
	}
	missing := 0
	for _, s := range in.SignatureResults {
		m.SigIndex[sigKey{manifest: s.Manifest, root: s.Root}] = s.Valid
	}
	// A synthetic signature result is evidence about a specific manifest.
	// If none of the results reference a manifest we actually have, the
	// synthetic results cannot be evaluated offline; fall back to the
	// declared signers and say so instead of silently rejecting everything.
	for _, mf := range m.Manifests {
		found := false
		for _, s := range in.SignatureResults {
			if s.Manifest == mf.ID {
				found = true
				break
			}
		}
		if !found {
			missing++
		}
	}
	if len(in.SignatureResults) > 0 && missing == len(m.Manifests) {
		m.Warnings = append(m.Warnings, fmt.Sprintf("%d signature result(s) reference no known manifest; falling back to declared signers", len(in.SignatureResults)))
		m.SigIndex = map[sigKey]bool{}
		m.SigIgnored = true
	}

	// Crash cuts ----------------------------------------------------------
	m.Cuts = normalizeCuts(in.CrashCuts, m.Roots)
	return m, nil
}

// recomputeTrust derives the boot trust set.  A rotation only takes effect
// when both old and new roots have approved it; otherwise the machine remains
// on the original generation.  Recovery is limited to the immediately previous
// generation ("前一套清单").
func (m *Model) recomputeTrust() {
	rot := m.Device.Rotation
	approved := len(rot) == 2 && rot[0] != rot[1] &&
		containsInt(m.Roots, rot[0]) && containsInt(m.Roots, rot[1])
	m.RotationApproved = approved

	declared := m.DeclaredCurrent
	current := m.Roots[0]
	previous := -1
	if approved {
		current = maxInt(rot[0], rot[1])
		previous = minInt(rot[0], rot[1])
	} else {
		m.NoRecovery = true
	}

	m.Trust = Trust{
		DeclaredCurrentRoot:  declared,
		PreviousRoot:         previous,
		RotationApproved:     approved,
		EffectiveCurrentRoot: current,
		NormalRoots:          []int{current},
	}
	if previous >= 0 {
		m.Trust.RecoveryRoots = []int{previous}
	} else {
		m.Trust.RecoveryRoots = nil
	}
}

func (m *Model) lookupRoot(r int) (int, bool) {
	for _, x := range m.Roots {
		if x == r {
			return r, true
		}
	}
	return 0, false
}

func normalizeManifests(in []ManifestInput) []Manifest {
	out := make([]Manifest, 0, len(in))
	seen := map[string]bool{}
	for i, mi := range in {
		id := mi.ID
		if id == "" {
			id = fmt.Sprintf("input-%d", i)
		}
		if seen[id] {
			id = fmt.Sprintf("%s-%d", id, i)
		}
		seen[id] = true
		kind := strings.ToLower(strings.TrimSpace(mi.Kind))
		if kind == "" {
			kind = "any"
		}
		out = append(out, Manifest{
			ID:      id,
			Root:    mi.Root,
			Counter: mi.Counter,
			Signers: uniqueInts(mi.Signers),
			Modules: mi.Modules,
			Kind:    kind,
			Origin:  "input",
		})
	}
	return out
}

// synthesizeManifests emits one installed baseline per root generation plus a
// jointly-signed rotation manifest.  Building the set from every generation,
// not just the current one, lets each crash-reachable state (which may have
// lost the rotation write) find a manifest it is entitled to boot.
func synthesizeManifests(m *Model) []Manifest {
	var out []Manifest
	for _, r := range m.Roots {
		kind := "normal"
		if r == m.Roots[0] {
			kind = "normal"
		}
		out = append(out, Manifest{
			ID:      fmt.Sprintf("root-%d", r),
			Root:    r,
			Counter: m.BackupCounter,
			Signers: []int{r},
			Modules: m.modulesForRoot(r),
			Kind:    kind,
			Origin:  "synthetic",
		})
	}
	if m.RotationApproved {
		rotation := m.Trust.EffectiveCurrentRoot
		out = append(out, Manifest{
			ID:      fmt.Sprintf("rotation-%d-%d", m.ApprovedRotation[0], m.ApprovedRotation[1]),
			Root:    rotation,
			Counter: m.BackupCounter,
			Signers: append([]int(nil), m.ApprovedRotation...),
			Modules: m.modulesForRoot(rotation),
			Kind:    "rotation",
			Origin:  "synthetic",
		})
	}
	return out
}

// modulesForRoot returns the module set installed under a given root
// generation.  modulesByRoot wins when supplied; otherwise every generation
// carries the full module list.
func (m *Model) modulesForRoot(root int) []ModuleInput {
	if set, ok := m.ModulesByRoot[root]; ok {
		out := make([]ModuleInput, 0, len(set))
		for _, mod := range set {
			if mod.Hash == "" {
				mod.Hash = m.Hashes[mod.Name]
			}
			out = append(out, mod)
		}
		return out
	}
	out := make([]ModuleInput, 0, len(m.Modules))
	for _, name := range m.Modules {
		out = append(out, ModuleInput{Name: name, Hash: m.Hashes[name]})
	}
	return out
}

func normalizeCuts(in []CrashCut, roots []int) []CrashCut {
	if len(in) == 0 {
		// No explicit crash points: crashStates will enumerate all in-flight
		// write orders and crash prefixes.
		return nil
	}
	out := make([]CrashCut, 0, len(in))
	for i, c := range in {
		order := make([]string, 0, len(c.Order))
		for _, raw := range c.Order {
			name := strings.ToLower(strings.TrimSpace(raw))
			switch name {
			case "counter", "withdrawal", "ledger", "rotation":
				if name == "ledger" {
					name = "withdrawal"
				}
				order = append(order, name)
			default:
				order = append(order, "invalid:"+name)
			}
		}
		cut := CrashCut{Order: order, CrashAfter: c.CrashAfter, Label: c.Label}
		if cut.Label == "" {
			cut.Label = fmt.Sprintf("cut-%d[%s]", i, strings.Join(order, ","))
		}
		if cut.CrashAfter == nil {
			// Default to the boundary between the listed durable writes.
			mid := len(order) / 2
			cut.CrashAfter = &mid
		} else if *cut.CrashAfter < 0 || *cut.CrashAfter > len(order) {
			clamped := maxInt(0, minInt(*cut.CrashAfter, len(order)))
			cut.CrashAfter = &clamped
		}
		out = append(out, cut)
	}
	return out
}

// MetricKey returns a stable key for a device state, used to detect whether
// two crash cuts land in the same recoverable state.
func (s DeviceState) MetricKey() string {
	var b strings.Builder
	fmt.Fprintf(&b, "c=%d|r=", s.Counter)
	for i, r := range s.Rotation {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d", r)
	}
	b.WriteString("|w=")
	for _, w := range s.SeenWithdrawals {
		fmt.Fprintf(&b, "%s@%d;", w.Module, w.AtCounter)
	}
	return b.String()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
