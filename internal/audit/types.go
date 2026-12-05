package audit

import (
	"encoding/json"
	"fmt"
	"sort"
)

// Input is the offline-audit input.  Only "roots" and "modules" are strictly
// required; everything else has a conservative default so that the sample in
// task/rotate-crash.json can be audited without hand-written manifests.
type Input struct {
	Roots            []int             `json:"roots"`
	CurrentRoot      *int              `json:"currentRoot,omitempty"`
	ApprovedRotation []int             `json:"approvedRotation,omitempty"`
	Modules          []string          `json:"modules"`
	Hashes           map[string]string `json:"hashes,omitempty"`
	Withdrawals      []Withdrawal      `json:"withdrawals,omitempty"`
	BackupCounter    *int              `json:"backupCounter,omitempty"`
	CrashCuts        []CrashCut        `json:"crashCuts,omitempty"`
	Device           *DeviceInput      `json:"device,omitempty"`
	Manifests        []ManifestInput   `json:"manifests,omitempty"`
	SignatureResults []SigResult       `json:"signatureResults,omitempty"`

	// ModulesByRoot supplies a distinct module list per signing root: root 1's
	// installed baseline, root 2's, and so on.  When present it takes
	// precedence over Modules for each manifest rooted at that generation.
	ModulesByRoot map[string][]ModuleInput `json:"modulesByRoot,omitempty"`

	// EnforceWithdrawalFloor turns on an optional stricter rule: a manifest
	// at or beyond the counter at which a module was withdrawn is rejected
	// even when the local machine has not persisted the withdrawal entry.
	// It is off by default because the incident model in the task relies on
	// the local withdrawal ledger being the authority during recovery.
	EnforceWithdrawalFloor bool `json:"enforceWithdrawalFloor,omitempty"`
}

type Withdrawal struct {
	Module    string `json:"module"`
	AtCounter int    `json:"atCounter"`
}

func (w *Withdrawal) UnmarshalJSON(b []byte) error {
	var arr []json.RawMessage
	if err := json.Unmarshal(b, &arr); err == nil && len(arr) >= 2 {
		if err := json.Unmarshal(arr[0], &w.Module); err != nil {
			return fmt.Errorf("withdrawal module: %w", err)
		}
		if err := json.Unmarshal(arr[1], &w.AtCounter); err != nil {
			return fmt.Errorf("withdrawal counter: %w", err)
		}
		return nil
	}
	type obj struct {
		Module    string `json:"module"`
		AtCounter int    `json:"atCounter"`
		Counter   int    `json:"counter"`
	}
	var o obj
	if err := json.Unmarshal(b, &o); err != nil {
		return fmt.Errorf("withdrawal must be [\"module\", counter] or an object: %w", err)
	}
	w.Module = o.Module
	w.AtCounter = o.AtCounter
	if o.AtCounter == 0 && o.Counter != 0 {
		w.AtCounter = o.Counter
	}
	if w.Module == "" {
		return fmt.Errorf("withdrawal module is empty")
	}
	return nil
}

type CrashCut struct {
	Order      []string `json:"order"`
	CrashAfter *int     `json:"crashAfter,omitempty"`
	Label      string   `json:"label,omitempty"`
}

func (c *CrashCut) UnmarshalJSON(b []byte) error {
	var arr []string
	if err := json.Unmarshal(b, &arr); err == nil {
		c.Order = arr
		return nil
	}
	type obj struct {
		Order      []string `json:"order"`
		CrashAfter *int     `json:"crashAfter"`
		Label      string   `json:"label"`
	}
	var o obj
	if err := json.Unmarshal(b, &o); err != nil {
		return fmt.Errorf("crash cut must be an array of write names or an object: %w", err)
	}
	c.Order = o.Order
	c.CrashAfter = o.CrashAfter
	c.Label = o.Label
	if len(c.Order) == 0 {
		return fmt.Errorf("crash cut order is empty")
	}
	return nil
}

type DeviceInput struct {
	Counter          *int         `json:"counter,omitempty"`
	PendingCounter   *int         `json:"pendingCounter,omitempty"`
	CurrentRoot      *int         `json:"currentRoot,omitempty"`
	ApprovedRotation *[]int       `json:"approvedRotation,omitempty"`
	SeenWithdrawals  []Withdrawal `json:"seenWithdrawals,omitempty"`
	// PendingWithdrawals are the withdrawal writes that were in flight when
	// power was lost.  They default to the global withdrawal set.
	PendingWithdrawals []Withdrawal `json:"pendingWithdrawals,omitempty"`
}

type ModuleInput struct {
	Name string `json:"name"`
	Hash string `json:"hash,omitempty"`
}

func (m *ModuleInput) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		m.Name = s
		return nil
	}
	type obj struct {
		Name string `json:"name"`
		Hash string `json:"hash"`
	}
	var o obj
	if err := json.Unmarshal(b, &o); err != nil {
		return fmt.Errorf("module must be a name or {name,hash} object: %w", err)
	}
	m.Name = o.Name
	m.Hash = o.Hash
	return nil
}

type ManifestInput struct {
	ID      string        `json:"id"`
	Root    int           `json:"root"`
	Counter int           `json:"counter"`
	Signers []int         `json:"signers,omitempty"`
	Modules []ModuleInput `json:"modules"`
	// Kind may be "normal", "recovery" or "any" (default: any).
	Kind string `json:"kind,omitempty"`
}

type SigResult struct {
	Manifest string `json:"manifest"`
	Root     int    `json:"root"`
	Valid    bool   `json:"valid"`
}

// Manifest is the normalized internal form of a candidate boot manifest.
type Manifest struct {
	ID      string
	Root    int
	Counter int
	Signers []int
	Modules []ModuleInput
	Kind    string
	Origin  string // "input" or "synthetic"
}

type ScaleInput struct {
	Devices        int    `json:"devices"`
	Seed           int64  `json:"seed"`
	BatchSize      int    `json:"batchSize,omitempty"`
	BatchSwitch    int    `json:"batchSwitch,omitempty"`
	WithdrawModule string `json:"withdrawModule,omitempty"`
}

// DeviceState is the durable local state of one machine.  SeenWithdrawals is
// the withdrawal ledger; it is authoritative during recovery, which is why a
// crash cut that loses the ledger can resurrect a withdrawn module.
type DeviceState struct {
	Counter         int          `json:"counter"`
	SeenWithdrawals []Withdrawal `json:"seenWithdrawals"`
	Rotation        []int        `json:"rotation"`
	CurrentRoot     int          `json:"currentRoot,omitempty"`
}

type Trust struct {
	DeclaredCurrentRoot  int
	PreviousRoot         int
	RotationApproved     bool
	EffectiveCurrentRoot int
	NormalRoots          []int
	RecoveryRoots        []int
	NoRecovery           bool
}

type CrashState struct {
	ID            string
	CutID         string
	Order         []string
	CrashAfter    int
	Boundary      bool
	State         DeviceState
	AppliedWrites []string
}

type BootResult struct {
	ManifestID string
	Mode       string // normal | recovery
	Accepted   bool
	Reasons    []string
	Blocked    []string
	Released   []string
	Manifest   Manifest
}

type ModuleVerdict struct {
	Name              string      `json:"name"`
	AlwaysForbidden   bool        `json:"alwaysForbidden"`
	Reason            string      `json:"reason"`
	ReleasedInStates  []string    `json:"releasedIn,omitempty"`
	BlockedInStates   []string    `json:"blockedIn,omitempty"`
	ForbiddenInStates []string    `json:"forbiddenIn,omitempty"`
	UnrecoverableIn   []string    `json:"unrecoverableIn,omitempty"`
	ShortestExposure  *PathResult `json:"shortestReleasePath,omitempty"`
}

type PathResult struct {
	FromState  string      `json:"fromState"`
	Target     string      `json:"targetState"`
	Length     int         `json:"transitions"`
	Operations []Operation `json:"operations"`
	Released   []string    `json:"released"`
	ManifestID string      `json:"manifestId"`
	Mode       string      `json:"mode"`
}

type Operation struct {
	Kind    string `json:"kind"` // persist_counter, persist_withdrawal, persist_rotation, crash, boot
	Detail  string `json:"detail,omitempty"`
	Counter int    `json:"counter,omitempty"`
	Module  string `json:"module,omitempty"`
}

// Normalization helpers ----------------------------------------------------

func uniqueInts(in []int) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func uniqueWithdrawals(in []Withdrawal) []Withdrawal {
	type key struct {
		m string
		c int
	}
	seen := map[key]bool{}
	out := make([]Withdrawal, 0, len(in))
	for _, w := range in {
		k := key{w.Module, w.AtCounter}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Module != out[j].Module {
			return out[i].Module < out[j].Module
		}
		return out[i].AtCounter < out[j].AtCounter
	})
	return out
}

func containsInt(set []int, v int) bool {
	for _, x := range set {
		if x == v {
			return true
		}
	}
	return false
}

func containsString(set []string, v string) bool {
	for _, x := range set {
		if x == v {
			return true
		}
	}
	return false
}

func seenWithdrawal(states []Withdrawal, module string) (Withdrawal, bool) {
	for _, w := range states {
		if w.Module == module {
			return w, true
		}
	}
	return Withdrawal{}, false
}
