package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// Report is the complete result of an offline audit run.
type Report struct {
	Roots              []int            `json:"roots"`
	DeclaredCurrent    int              `json:"declaredCurrentRoot"`
	ApprovedRotation   []int            `json:"approvedRotation"`
	RotationApproved   bool             `json:"rotationApproved"`
	Trust              Trust            `json:"trust"`
	Device             DeviceState      `json:"device"`
	PendingCounter     int              `json:"pendingCounter"`
	BackupCounter      int              `json:"backupCounter"`
	Withdrawals        []Withdrawal     `json:"withdrawals"`
	PendingWithdrawals []Withdrawal     `json:"pendingWithdrawals"`
	CrashStates        []CrashStateView `json:"crashStates"`
	Verdicts           []ModuleVerdict  `json:"verdicts"`
	Observations       []string         `json:"observations"`
	Warnings           []string         `json:"warnings,omitempty"`
	EnforceFloor       bool             `json:"enforceWithdrawalFloor"`
	ElapsedMillis      int64            `json:"elapsedMillis"`
	Scale              *ScaleReport     `json:"scale,omitempty"`
}

type CrashStateView struct {
	ID            string       `json:"id"`
	Cut           string       `json:"cut"`
	Order         []string     `json:"order"`
	CrashAfter    int          `json:"crashAfter"`
	Boundary      bool         `json:"boundary"`
	AppliedWrites []string     `json:"appliedWrites"`
	State         DeviceState  `json:"state"`
	Outcomes      []BootView   `json:"outcomes"`
	Rejected      []RejectView `json:"rejected,omitempty"`
}

type BootView struct {
	ManifestID string   `json:"manifestId"`
	Root       int      `json:"root"`
	Mode       string   `json:"mode"`
	Counter    int      `json:"counter"`
	Released   []string `json:"released"`
}

type RejectView struct {
	ManifestID string   `json:"manifestId"`
	Root       int      `json:"root"`
	Mode       string   `json:"mode,omitempty"`
	Reasons    []string `json:"reasons"`
}

// ReadInput decodes an audit input file.  The path "-" reads stdin.
func ReadInput(path string, in *Input) error {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(in); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// Run normalizes the input, enumerates the crash-reachable states, verifies
// every candidate manifest in every state, computes module verdicts, and
// optionally runs the 1000-device scale experiment.
func Run(in *Input, scale *ScaleInput) (*Report, error) {
	m, err := normalizeInput(in)
	if err != nil {
		return nil, err
	}
	states, err := crashStates(m)
	if err != nil {
		return nil, err
	}

	rep := &Report{
		Roots:              m.Roots,
		DeclaredCurrent:    m.DeclaredCurrent,
		ApprovedRotation:   m.ApprovedRotation,
		RotationApproved:   m.RotationApproved,
		Trust:              m.Trust,
		Device:             m.Device,
		PendingCounter:     m.PendingCounter,
		BackupCounter:      m.BackupCounter,
		Withdrawals:        m.Withdrawals,
		PendingWithdrawals: m.PendingWithdrawals,
		EnforceFloor:       m.EnforceFloor,
		Warnings:           m.Warnings,
	}
	rep.Device.Rotation = m.Device.Rotation

	for _, cs := range states {
		view := CrashStateView{
			ID:            cs.ID,
			Cut:           cs.CutID,
			Order:         cs.Order,
			CrashAfter:    cs.CrashAfter,
			Boundary:      cs.Boundary,
			AppliedWrites: cs.AppliedWrites,
			State:         cs.State,
		}
		for _, mf := range m.Manifests {
			r := m.bootInState(cs.State, mf)
			if r.Accepted {
				view.Outcomes = append(view.Outcomes, BootView{
					ManifestID: r.ManifestID,
					Root:       mf.Root,
					Mode:       r.Mode,
					Counter:    mf.Counter,
					Released:   r.Released,
				})
			} else {
				view.Rejected = append(view.Rejected, RejectView{
					ManifestID: mf.ID,
					Root:       mf.Root,
					Mode:       r.Mode,
					Reasons:    r.Reasons,
				})
			}
		}
		rep.CrashStates = append(rep.CrashStates, view)
	}

	verdicts, err := verdictsFromStates(m, states)
	if err != nil {
		return nil, err
	}
	rep.Verdicts = verdicts
	rep.Observations = observations(m, states, verdicts)

	if scale != nil {
		sc, err := runScale(scale, m)
		if err != nil {
			return nil, err
		}
		rep.Scale = sc
	}
	return rep, nil
}

// observations states, in plain language, which of the model's guarantees
// actually hold for this input.  They are derived, never hard-coded.
func observations(m *Model, states []CrashState, verdicts []ModuleVerdict) []string {
	var out []string
	out = append(out, fmt.Sprintf("model: roots=%v current=%d previous=%d rotationApproved=%v backupCounter=%d",
		m.Roots, m.Trust.EffectiveCurrentRoot, m.Trust.PreviousRoot, m.RotationApproved, m.BackupCounter))

	leaks := []string{}
	for _, st := range states {
		for _, o := range visibleOutcomes(m, st.State) {
			for _, mod := range o.Released {
				if _, withdrawn := seenWithdrawal(m.Device.SeenWithdrawals, mod); withdrawn {
					// already persisted before the crash: correctly blocked
					continue
				}
				if _, known := m.withdrawalFor(m.BackupCounter, mod); !known {
					continue
				}
				leaks = append(leaks, fmt.Sprintf("state %s / %s (%s): %s@counter=%d", st.ID, o.ManifestID, o.Mode, mod, st.State.Counter))
			}
		}
	}
	if len(leaks) > 0 {
		sort.Strings(leaks)
		out = append(out, "recovery resurrection observed: "+strings.Join(uniqueStrings(leaks), ", "))
	} else {
		out = append(out, "no withdrawn module is released in any crash-reachable state")
	}

	if m.SigIgnored {
		out = append(out, "signature results were present but referenced no known manifest; signature checks used the declared signers")
	}

	for _, v := range verdicts {
		if v.AlwaysForbidden {
			out = append(out, fmt.Sprintf("%s: certainly forbidden in all recoverable states", v.Name))
		} else if v.ShortestExposure != nil {
			out = append(out, fmt.Sprintf("%s: not certainly forbidden; shortest legal release is %d transition(s) from %s",
				v.Name, v.ShortestExposure.Length, v.ShortestExposure.FromState))
		} else {
			out = append(out, fmt.Sprintf("%s: not certainly forbidden (no release path found in scope)", v.Name))
		}
	}

	if m.Trust.PreviousRoot >= 0 {
		out = append(out, fmt.Sprintf("recovery root %d is only readable with a counter <= backup counter %d", m.Trust.PreviousRoot, m.BackupCounter))
	} else {
		out = append(out, "no previous generation is readable; recovery cannot fall back")
	}
	return out
}

// String renders the text report used by the CLI.
func (r *Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "roots: %v  declared current: %d  effective current: %d  previous: %d\n",
		r.Roots, r.DeclaredCurrent, r.Trust.EffectiveCurrentRoot, r.Trust.PreviousRoot)
	fmt.Fprintf(&b, "rotation approved by both roots: %v\n", r.RotationApproved)
	fmt.Fprintf(&b, "device: counter=%d rotations=%v withdrawals=%s\n",
		r.Device.Counter, r.Device.Rotation, formatWithdrawalSet(r.Device.SeenWithdrawals))
	fmt.Fprintf(&b, "pending: counter=%d withdrawals=%s  backup counter=%d\n",
		r.PendingCounter, formatWithdrawalSet(r.PendingWithdrawals), r.BackupCounter)
	if r.EnforceFloor {
		b.WriteString("withdrawal floor enforcement: ON (stricter than the incident model)\n")
	} else {
		b.WriteString("withdrawal floor enforcement: OFF (local ledger is authoritative, as in the incident)\n")
	}
	b.WriteString("\ncrash-reachable states and visible outcomes:\n")
	for _, s := range r.CrashStates {
		fmt.Fprintf(&b, "  %s  cut=%s order=%v crashAfter=%d boundary=%v\n", s.ID, s.Cut, s.Order, s.CrashAfter, s.Boundary)
		fmt.Fprintf(&b, "      state: counter=%d rotations=%v withdrawals=%s\n", s.State.Counter, s.State.Rotation, formatWithdrawalSet(s.State.SeenWithdrawals))
		if len(s.AppliedWrites) > 0 {
			fmt.Fprintf(&b, "      durable writes: %v\n", s.AppliedWrites)
		}
		for _, o := range s.Outcomes {
			fmt.Fprintf(&b, "      ACCEPT %-26s root=%d mode=%-8s counter=%-3d released=%v\n", o.ManifestID, o.Root, o.Mode, o.Counter, o.Released)
		}
		for _, rj := range s.Rejected {
			fmt.Fprintf(&b, "      REJECT %-26s root=%d mode=%-8s %s\n", rj.ManifestID, rj.Root, rj.Mode, strings.Join(rj.Reasons, "; "))
		}
	}

	b.WriteString("\nmodule verdicts:\n")
	for _, v := range r.Verdicts {
		status := "certainly forbidden"
		if !v.AlwaysForbidden {
			status = "NOT certainly forbidden"
		}
		fmt.Fprintf(&b, "  %-10s %s  (%s)\n", v.Name, status, v.Reason)
		for _, s := range v.ReleasedInStates {
			fmt.Fprintf(&b, "      released: %s\n", s)
		}
		for _, s := range v.ForbiddenInStates {
			fmt.Fprintf(&b, "      forbidden: %s\n", s)
		}
		if v.ShortestExposure != nil && len(v.ShortestExposure.Operations) > 0 {
			fmt.Fprintf(&b, "      shortest legal ledger path to an actual release (%d transitions, target %s):\n", v.ShortestExposure.Length, v.ShortestExposure.Target)
			for i, op := range v.ShortestExposure.Operations {
				fmt.Fprintf(&b, "        %d. %s\n", i+1, formatOperation(op))
			}
			fmt.Fprintf(&b, "      released on arrival: %v via %s (%s)\n",
				v.ShortestExposure.Released, v.ShortestExposure.ManifestID, v.ShortestExposure.Mode)
		}
	}

	b.WriteString("\nobservations:\n")
	for _, o := range r.Observations {
		fmt.Fprintf(&b, "  - %s\n", o)
	}
	if len(r.Warnings) > 0 {
		b.WriteString("\nwarnings:\n")
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "  ! %s\n", w)
		}
	}

	if r.Scale != nil {
		b.WriteString("\n")
		b.WriteString(r.Scale.String())
	}
	return b.String()
}

func mPendingWithdrawals(m *Model) []Withdrawal { return m.PendingWithdrawals }

func formatWithdrawalSet(ws []Withdrawal) string {
	if len(ws) == 0 {
		return "{}"
	}
	parts := make([]string, 0, len(ws))
	for _, w := range ws {
		parts = append(parts, fmt.Sprintf("%s@%d", w.Module, w.AtCounter))
	}
	return "{" + strings.Join(parts, ",") + "}"
}
