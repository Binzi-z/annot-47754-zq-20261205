package audit

import (
	"fmt"
	"sort"
	"strings"
)

// ScaleReport is the measured "1000 machines sharing one root" experiment.
// Each device is placed in one of the crash states the small model proved
// recoverable.  We count the boot branches it can still take and measure which
// of them flip when one module is withdrawn.
type ScaleReport struct {
	Devices        int            `json:"devices"`
	Seed           int64          `json:"seed"`
	BatchSize      int            `json:"batchSize"`
	WithdrawModule string         `json:"withdrawModule"`
	Before         BranchStats    `json:"before"`
	After          BranchStats    `json:"after"`
	Withdrawal     WithdrawEffect `json:"withdrawalEffect"`
	Scope          ScopeStats     `json:"scope"`
	Example        *PathResult    `json:"exampleRelease,omitempty"`
	PerDeviceAfter map[string]int `json:"perDeviceAfter,omitempty"`
}

type BranchStats struct {
	Total        int `json:"total"`
	PerDeviceMin int `json:"perDeviceMin"`
	PerDeviceMax int `json:"perDeviceMax"`
}

// WithdrawEffect separates the two populations the withdrawal split the fleet
// into: machines that had already persisted the ledger entry (branch removed)
// and machines that lost the in-flight ledger write (branch still leaks).
type WithdrawEffect struct {
	CacheBranchesBefore int `json:"cacheBranchesBefore"`
	CacheBranchesAfter  int `json:"cacheBranchesAfter"`
	BranchesChanged     int `json:"branchesChanged"`
	DevicesRecomputed   int `json:"devicesRecomputed"`
	DevicesStillRelease int `json:"devicesStillRelease"`
}

type ScopeStats struct {
	Roots     []int    `json:"roots"`
	Manifests []string `json:"manifests"`
	Modules   []string `json:"modules"`
	Modes     []string `json:"modes"`
}

type deviceSpec struct {
	id       int
	batch    int
	upgraded bool
	state    DeviceState
}

func runScale(in *ScaleInput, base *Model) (*ScaleReport, error) {
	n := in.Devices
	if n <= 0 {
		n = 1000
	}
	batch := in.BatchSize
	if batch <= 0 {
		batch = n / 10
		if batch == 0 {
			batch = 1
		}
	}
	withdrawModule := in.WithdrawModule
	if withdrawModule == "" {
		if len(base.Withdrawals) > 0 {
			withdrawModule = base.Withdrawals[0].Module
		} else if len(base.Modules) > 0 {
			withdrawModule = base.Modules[len(base.Modules)-1]
		} else {
			return nil, fmt.Errorf("scale run needs at least one module")
		}
	}
	if !containsString(base.Modules, withdrawModule) {
		if _, known := base.withdrawalFor(1<<30, withdrawModule); !known {
			return nil, fmt.Errorf("withdrawModule %q is unknown to the model", withdrawModule)
		}
	}
	if _, withdrawn := seenWithdrawal(base.Device.SeenWithdrawals, withdrawModule); withdrawn {
		return nil, fmt.Errorf("withdrawModule %q is already durable on the starting device; the fleet would have no recovery branch to recompute", withdrawModule)
	}
	if len(base.PendingWithdrawals) == 0 {
		return nil, fmt.Errorf("scale experiment needs a pending withdrawal to measure")
	}

	seed := in.Seed
	if seed == 0 {
		seed = 1
	}
	rng := uint64(seed) | 0x9e3779b97f4a7c15

	states, err := crashStates(base)
	if err != nil {
		return nil, err
	}
	phases := pickFleetStates(base, states)
	rotatedUp := phases[phaseKey{rotated: true, ledger: false}]
	rotatedDown := phases[phaseKey{rotated: true, ledger: true}]
	unrotatedUp := phases[phaseKey{rotated: false, ledger: false}]
	unrotatedDown := phases[phaseKey{rotated: false, ledger: true}]
	if rotatedUp == nil || unrotatedUp == nil {
		return nil, fmt.Errorf("scale run needs crash-reachable rotated and unrotated states")
	}
	if rotatedDown == nil {
		rotatedDown = rotatedUp
	}
	if unrotatedDown == nil {
		unrotatedDown = unrotatedUp
	}

	// The fleet is in a staggered upgrade: batches before the switch have
	// persisted the rotation, the switch batch is split, later batches have
	// not.  Each device is projected onto a crash state that matches its
	// upgrade phase, so recovery is only measured from recoverable states.
	switchBatch := in.BatchSwitch
	if in.BatchSwitch < 0 {
		switchBatch = 0
	} else if in.BatchSwitch == 0 {
		switchBatch = 1
		if switchBatch*batch >= n {
			switchBatch = 0
		}
	}

	devices := make([]deviceSpec, 0, n)
	for i := 0; i < n; i++ {
		b := i / batch
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		upgraded := b < switchBatch
		if b == switchBatch {
			upgraded = int(rng%2) == 0 // half the switch batch completed
		}
		// The withdrawal ledger write either landed before the crash or was
		// lost; this is the split the crash cuts create in reality.
		ledgerLanded := int(rng>>1)%2 == 0
		var st DeviceState
		switch {
		case upgraded && ledgerLanded:
			st = *rotatedDown
		case upgraded:
			st = *rotatedUp
		case ledgerLanded:
			st = *unrotatedDown
		default:
			st = *unrotatedUp
		}
		devices = append(devices, deviceSpec{id: i, batch: b, upgraded: upgraded, state: st})
	}

	// Before: the withdrawal does not exist at all (no token, no ledger
	// entry).  After: it is pending fleet-wide.  Devices whose recovered
	// ledger already contains it block the module; devices that lost the
	// ledger write still release it.
	beforeM := cloneModelWithoutWithdrawal(base)
	beforeDevices := devicesWithoutWithdrawal(devices, withdrawModule)
	before, _, _ := measureFleet(beforeM, beforeDevices, withdrawModule)
	after, scope, example := measureFleet(base, devices, withdrawModule)

	// How many branches each device crosses when the withdrawal lands.  A
	// device loses exactly its cache-releasing branches if the ledger is
	// present; a device that lost the ledger keeps every branch.  "Before" is
	// measured with both the token and the ledger entry removed, so the
	// comparison is between two internally consistent worlds.
	changed := 0
	withLedger := 0
	stillRelease := 0
	for i, d := range devices {
		_, persisted := seenWithdrawal(d.state.SeenWithdrawals, withdrawModule)
		bWithout := hasReleaseBranch(beforeM, beforeDevices[i].state, withdrawModule)
		bWith := hasReleaseBranch(base, d.state, withdrawModule)
		if persisted {
			withLedger++
		}
		stillRelease += bWith
		if bWithout != bWith {
			changed += bWithout - bWith
		}
	}

	effect := WithdrawEffect{
		CacheBranchesBefore: before.cacheBranches,
		CacheBranchesAfter:  after.cacheBranches,
		BranchesChanged:     changed,
		DevicesRecomputed:   withLedger,
		DevicesStillRelease: stillRelease,
	}

	perDevice := map[string]int{}
	for _, rep := range after.perDevice {
		perDevice[rep.deviceID] = rep.branches
	}

	return &ScaleReport{
		Devices:        n,
		Seed:           seed,
		BatchSize:      batch,
		WithdrawModule: withdrawModule,
		Before:         before.stats,
		After:          after.stats,
		Withdrawal:     effect,
		Scope:          scope,
		Example:        example,
		PerDeviceAfter: perDevice,
	}, nil
}

// phaseKey indexes the four fleet states: rotation persisted or not, and the
// withdrawal ledger write landed or not.
type phaseKey struct {
	rotated bool
	ledger  bool
}

// pickFleetStates maps the fleet's phases onto crash-reachable states.  For
// each (rotation, ledger) combination it keeps the highest-ranked reachable
// state.  When the audited cuts do not model a write, a synthetic projection
// of the durable state fills in that cell.
func pickFleetStates(m *Model, states []CrashState) map[phaseKey]*DeviceState {
	ledgerModules := map[string]bool{}
	for _, w := range m.PendingWithdrawals {
		ledgerModules[w.Module] = true
	}
	out := map[phaseKey]*DeviceState{}
	for i := range states {
		st := states[i].State
		rotated := len(m.PendingRotation) == 2 && sameInts(st.Rotation, m.PendingRotation)
		hasLedger := false
		for name := range ledgerModules {
			if _, ok := seenWithdrawal(st.SeenWithdrawals, name); ok {
				hasLedger = true
			}
		}
		key := phaseKey{rotated: rotated, ledger: hasLedger}
		if cur, ok := out[key]; !ok || rankState(st) > rankState(*cur) {
			cp := st
			out[key] = &cp
		}
	}
	if _, ok := out[phaseKey{rotated: true, ledger: false}]; !ok {
		cp := DeviceState{
			Counter:         m.PendingCounter,
			SeenWithdrawals: append([]Withdrawal(nil), m.Device.SeenWithdrawals...),
			Rotation:        cloneInts(m.ApprovedRotation),
		}
		out[phaseKey{rotated: true, ledger: false}] = &cp
	}
	if _, ok := out[phaseKey{rotated: false, ledger: false}]; !ok {
		cp := DeviceState{
			Counter:         m.Device.Counter,
			SeenWithdrawals: append([]Withdrawal(nil), m.Device.SeenWithdrawals...),
		}
		out[phaseKey{rotated: false, ledger: false}] = &cp
	}
	// The ledger-landed phases may be missing if the audited cuts only model
	// the crash that lost the ledger.  The other crash cut is the one where
	// the ledger survived, so project it from the corresponding unrotated /
	// rotated phase plus the pending withdrawal entries.
	for _, rotated := range []bool{false, true} {
		key := phaseKey{rotated: rotated, ledger: true}
		if _, ok := out[key]; ok {
			continue
		}
		up := out[phaseKey{rotated: rotated, ledger: false}]
		if up == nil {
			continue
		}
		cp := *up
		cp.SeenWithdrawals = uniqueWithdrawals(append(append([]Withdrawal(nil), up.SeenWithdrawals...), m.PendingWithdrawals...))
		out[key] = &cp
	}
	return out
}

func rankState(st DeviceState) int { return st.Counter*1000 + len(st.SeenWithdrawals) }

func cloneModelWithoutWithdrawal(m *Model) *Model {
	clone := *m
	clone.Withdrawals = nil
	clone.PendingWithdrawals = nil
	return &clone
}

// devicesWithoutWithdrawal strips the module from each device's persisted
// ledger, reconstructing the fleet as it was before the withdrawal existed.
func devicesWithoutWithdrawal(devices []deviceSpec, module string) []deviceSpec {
	out := make([]deviceSpec, 0, len(devices))
	for _, d := range devices {
		st := d.state
		st.SeenWithdrawals = withoutWithdrawal(st.SeenWithdrawals, module)
		d.state = st
		out = append(out, d)
	}
	return out
}

func withoutWithdrawal(in []Withdrawal, module string) []Withdrawal {
	out := make([]Withdrawal, 0, len(in))
	for _, w := range in {
		if w.Module != module {
			out = append(out, w)
		}
	}
	return uniqueWithdrawals(out)
}

func hasReleaseBranch(m *Model, state DeviceState, module string) int {
	for _, b := range acceptedBranches(m, state) {
		if containsString(b.released, module) {
			return 1
		}
	}
	return 0
}

type fleetMeasurement struct {
	stats            BranchStats
	cacheBranches    int
	devicesWithCache int
	perDevice        []struct {
		deviceID string
		branches int
	}
}

type branch struct {
	manifestID string
	root       int
	mode       string
	released   []string
}

func acceptedBranches(m *Model, state DeviceState) []branch {
	var out []branch
	for _, mf := range m.Manifests {
		r := m.bootInState(state, mf)
		if !r.Accepted {
			continue
		}
		out = append(out, branch{manifestID: r.ManifestID, root: mf.Root, mode: r.Mode, released: r.Released})
	}
	return out
}

// measureFleet counts accepted boot branches per device.  When module is set,
// it also records every manifest/root through which the module is released.
func measureFleet(m *Model, devices []deviceSpec, module string) (fleetMeasurement, ScopeStats, *PathResult) {
	var (
		fm        fleetMeasurement
		minB      = -1
		maxB      = 0
		total     int
		roots     = map[int]bool{}
		manifests = map[string]bool{}
		modes     = map[string]bool{}
		modules   = map[string]bool{}
		example   *PathResult
	)

	for _, d := range devices {
		branches := 0
		deviceHasCache := false
		for _, mf := range m.Manifests {
			r := m.bootInState(d.state, mf)
			if !r.Accepted {
				continue
			}
			branches++
			if module == "" || !containsString(r.Released, module) {
				continue
			}
			deviceHasCache = true
			fm.cacheBranches++
			roots[mf.Root] = true
			manifests[mf.ID] = true
			modes[r.Mode] = true
			modules[module] = true
			if example == nil {
				example = &PathResult{
					FromState:  fmt.Sprintf("device-%d", d.id),
					Target:     fmt.Sprintf("device-%d", d.id),
					Length:     0,
					Released:   r.Released,
					ManifestID: r.ManifestID,
					Mode:       r.Mode,
					Operations: []Operation{{Kind: "boot", Detail: r.ManifestID + " (" + r.Mode + ")"}},
				}
			}
		}
		if deviceHasCache {
			fm.devicesWithCache++
		}
		if branches > maxB {
			maxB = branches
		}
		if minB < 0 || branches < minB {
			minB = branches
		}
		total += branches
		fm.perDevice = append(fm.perDevice, struct {
			deviceID string
			branches int
		}{deviceID: fmt.Sprintf("device-%d", d.id), branches: branches})
	}
	if minB < 0 {
		minB = 0
	}
	fm.stats = BranchStats{Total: total, PerDeviceMin: minB, PerDeviceMax: maxB}

	scope := ScopeStats{}
	for r := range roots {
		scope.Roots = append(scope.Roots, r)
	}
	for s := range manifests {
		scope.Manifests = append(scope.Manifests, s)
	}
	for s := range modes {
		scope.Modes = append(scope.Modes, s)
	}
	for s := range modules {
		scope.Modules = append(scope.Modules, s)
	}
	sort.Ints(scope.Roots)
	sort.Strings(scope.Manifests)
	sort.Strings(scope.Modes)
	sort.Strings(scope.Modules)
	return fm, scope, example
}

func (s *ScaleReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "scale experiment: devices=%d seed=%d batch=%d withdraw=%q\n", s.Devices, s.Seed, s.BatchSize, s.WithdrawModule)
	fmt.Fprintf(&b, "  boot branches before withdrawal: total=%d per-device=%d..%d\n",
		s.Before.Total, s.Before.PerDeviceMin, s.Before.PerDeviceMax)
	fmt.Fprintf(&b, "  boot branches after  withdrawal: total=%d per-device=%d..%d\n",
		s.After.Total, s.After.PerDeviceMin, s.After.PerDeviceMax)
	fmt.Fprintf(&b, "  branches that release %q before/after: %d/%d\n",
		s.WithdrawModule, s.Withdrawal.CacheBranchesBefore, s.Withdrawal.CacheBranchesAfter)
	fmt.Fprintf(&b, "  branches recomputed by the withdrawal: %d\n", s.Withdrawal.BranchesChanged)
	fmt.Fprintf(&b, "  devices whose ledger made the withdrawal take effect: %d/%d\n",
		s.Withdrawal.DevicesRecomputed, s.Devices)
	fmt.Fprintf(&b, "  devices that can still release %q from a crash state: %d/%d\n",
		s.WithdrawModule, s.Withdrawal.DevicesStillRelease, s.Devices)
	fmt.Fprintf(&b, "  recomputed scope: roots=%v manifests=%v modes=%v modules=%v\n",
		s.Scope.Roots, s.Scope.Manifests, s.Scope.Modes, s.Scope.Modules)
	if s.Example != nil {
		fmt.Fprintf(&b, "  example release: %s via %s/%s -> %v\n",
			s.Example.FromState, s.Example.ManifestID, s.Example.Mode, s.Example.Released)
	}
	return b.String()
}
