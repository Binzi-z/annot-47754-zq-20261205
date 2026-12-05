package audit

import (
	"fmt"
	"sort"
	"strings"
)

// visibleOutcomes lists, for one crash state, every manifest that can actually
// be booted and the modules that boot would release.  Only accepted boots are
// visible outcomes; rejected candidates are audit evidence, not visibility.
func visibleOutcomes(m *Model, state DeviceState) []BootResult {
	var out []BootResult
	for _, mf := range m.Manifests {
		r := m.bootInState(state, mf)
		if r.Accepted {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ManifestID != out[j].ManifestID {
			return out[i].ManifestID < out[j].ManifestID
		}
		return out[i].Mode < out[j].Mode
	})
	return out
}

// moduleVerdicts implements the "certainly forbidden across all recoverable
// states" question.
func moduleVerdicts(m *Model) ([]ModuleVerdict, error) {
	states, err := crashStates(m)
	if err != nil {
		return nil, err
	}
	return verdictsFromStates(m, states)
}

// verdictsFromStates decides, for each module, whether every recoverable
// state forbids it.  "Forbidden by every visible outcome" means: in each
// crash state, every accepted boot either rejects the module at the
// manifest/signature stage or blocks it via the recovered ledger -- and the
// state itself has at least one accepted boot (an unrecoverable state has no
// visible outcome and cannot vouch for a module).
func verdictsFromStates(m *Model, states []CrashState) ([]ModuleVerdict, error) {
	withdrawnModules := map[string]bool{}
	for _, w := range m.PendingWithdrawals {
		withdrawnModules[w.Module] = true
	}
	for _, w := range m.Withdrawals {
		withdrawnModules[w.Module] = true
	}

	entries := map[string]*moduleClassification{}
	verdicts := make([]ModuleVerdict, 0, len(m.Modules))
	for _, mod := range m.Modules {
		cls := &moduleClassification{name: mod, stateReleases: map[string]bool{}}
		entries[mod] = cls
		verdicts = append(verdicts, ModuleVerdict{Name: mod})
	}

	for _, cs := range states {
		outcomes := visibleOutcomes(m, cs.State)
		if len(outcomes) == 0 {
			for _, mod := range m.Modules {
				entries[mod].unrecoverable = append(entries[mod].unrecoverable, cs.ID)
			}
			continue
		}
		for _, out := range outcomes {
			for _, mod := range m.Modules {
				e := entries[mod]
				e.anyOutcome = true
				if containsString(out.Released, mod) {
					if !e.stateReleases[cs.ID] {
						e.stateReleases[cs.ID] = true
					}
					e.releasedSomewhere = true
					e.released = append(e.released, cs.ID+"/"+out.ManifestID)
				} else {
					e.blocked = append(e.blocked, cs.ID+"/"+out.ManifestID)
				}
			}
		}
		// A state forbids a module when it accepted boots but none release it.
		for _, mod := range m.Modules {
			if !entries[mod].stateReleases[cs.ID] {
				entries[mod].forbidden = append(entries[mod].forbidden, cs.ID)
			}
		}
	}

	for i := range verdicts {
		v := &verdicts[i]
		e := entries[v.Name]

		v.ReleasedInStates = e.released
		v.BlockedInStates = e.blocked
		v.ForbiddenInStates = e.forbidden
		v.UnrecoverableIn = e.unrecoverable

		switch {
		case !e.anyOutcome:
			v.AlwaysForbidden = false
			v.Reason = "no crash-reachable state has an accepted boot, so no recovery result can vouch for this module"
		case !e.releasedSomewhere:
			v.AlwaysForbidden = true
			v.Reason = "every accepted boot in every crash-reachable state blocks this module"
		default:
			v.AlwaysForbidden = false
			if withdrawnModules[v.Name] {
				v.Reason = "withdrawal token is not effective: at least one recoverable ledger lost it and still releases the module"
			} else {
				v.Reason = "module is not withdrawn; the installed baseline releases it"
			}
			path, err := shortestReleasePath(m, v.Name)
			if err != nil {
				return nil, err
			}
			v.ShortestExposure = path
		}
	}
	return verdicts, nil
}

type moduleClassification struct {
	name              string
	anyOutcome        bool
	releasedSomewhere bool
	stateReleases     map[string]bool
	released          []string
	blocked           []string
	forbidden         []string
	unrecoverable     []string
}

// shortestReleasePath searches the forward ledger model for the shortest
// sequence of legal writes/boots that releases the module from the current
// starting point (the durable state the crashed machine came back with).
// Booting straight from the start is a legal release of length zero; otherwise
// the path walks crash-cut transitions and boots at each recovery state.
func shortestReleasePath(m *Model, module string) (*PathResult, error) {
	states, err := crashStates(m)
	if err != nil {
		return nil, err
	}

	start := CrashState{ID: "START", State: m.Device}
	if out, ok := releaseBoot(m, start.State, module); ok {
		return &PathResult{
			FromState:  start.ID,
			Target:     start.ID,
			Length:     0,
			Released:   out.Released,
			ManifestID: out.ManifestID,
			Mode:       out.Mode,
			Operations: []Operation{{Kind: "boot", Detail: out.ManifestID + " (" + out.Mode + ")"}},
		}, nil
	}

	type node struct {
		state CrashState
		ops   []Operation
	}
	queue := []node{{state: start}}
	dist := map[string]int{start.ID: 0}
	seen := map[string]bool{start.ID: true}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		for _, next := range states {
			if seen[next.ID] || !transitionLegal(m, cur.state.State, next.State) {
				continue
			}
			seen[next.ID] = true
			nd := dist[cur.state.ID] + 1
			dist[next.ID] = nd
			ops := append(append([]Operation(nil), cur.ops...), transitionOps(m, cur.state.State, next.State)...)
			ops = append(ops, Operation{Kind: "crash", Detail: next.CutID})

			if out, ok := releaseBoot(m, next.State, module); ok {
				return &PathResult{
					FromState:  start.ID,
					Target:     next.ID,
					Length:     nd,
					Released:   out.Released,
					ManifestID: out.ManifestID,
					Mode:       out.Mode,
					Operations: append(append([]Operation(nil), ops...), Operation{Kind: "boot", Detail: out.ManifestID + " (" + out.Mode + ")"}),
				}, nil
			}
			queue = append(queue, node{state: next, ops: ops})
		}
	}
	return nil, nil
}

// releaseBoot returns the first accepted boot in a state that releases the
// requested module.
func releaseBoot(m *Model, state DeviceState, module string) (BootResult, bool) {
	for _, out := range visibleOutcomes(m, state) {
		if containsString(out.Released, module) {
			return out, true
		}
	}
	return BootResult{}, false
}

// transitionLegal says whether a recovered state can move to another
// recovered state by a write that lands in the same cut ordering.
func transitionLegal(m *Model, from, to DeviceState) bool {
	if to.Counter > from.Counter && to.Counter == m.PendingCounter {
		// counter write made durable
	} else if to.Counter == from.Counter {
	} else {
		return false
	}
	if len(to.SeenWithdrawals) > 0 {
		diff := false
		for _, w := range to.SeenWithdrawals {
			if _, ok := seenWithdrawal(from.SeenWithdrawals, w.Module); !ok {
				diff = true
			}
		}
		if diff {
			for _, w := range to.SeenWithdrawals {
				found := false
				for _, p := range m.PendingWithdrawals {
					if p.Module == w.Module && p.AtCounter == w.AtCounter {
						found = true
					}
				}
				if !found {
					return false
				}
			}
		}
	}
	if !sameInts(from.Rotation, to.Rotation) {
		if len(m.PendingRotation) != 2 || !sameInts(to.Rotation, m.PendingRotation) {
			return false
		}
	}
	// No state may lose a withdrawal it already persisted.
	for _, w := range from.SeenWithdrawals {
		if _, ok := seenWithdrawal(to.SeenWithdrawals, w.Module); !ok {
			return false
		}
	}
	return true
}

func transitionOps(m *Model, from, to DeviceState) []Operation {
	ops := []Operation{}
	if to.Counter > from.Counter {
		ops = append(ops, Operation{Kind: "persist_counter", Counter: to.Counter})
	}
	for _, w := range to.SeenWithdrawals {
		if _, ok := seenWithdrawal(from.SeenWithdrawals, w.Module); !ok {
			ops = append(ops, Operation{Kind: "persist_withdrawal", Module: w.Module, Counter: w.AtCounter})
		}
	}
	if !sameInts(from.Rotation, to.Rotation) && len(to.Rotation) == 2 {
		ops = append(ops, Operation{Kind: "persist_rotation", Detail: fmt.Sprintf("%v", to.Rotation)})
	}
	return ops
}

func formatOperation(op Operation) string {
	switch op.Kind {
	case "persist_counter":
		return fmt.Sprintf("persist counter=%d", op.Counter)
	case "persist_withdrawal":
		return fmt.Sprintf("persist withdrawal %s@%d", op.Module, op.Counter)
	case "persist_rotation":
		return "persist rotation " + op.Detail
	case "boot":
		return "boot " + op.Detail
	case "crash":
		return "crash at " + op.Detail + " (in-flight writes lost)"
	default:
		return strings.TrimSpace(op.Kind + " " + op.Detail)
	}
}

// PathStepText is the human-readable form of an operation, exported for the
// CLI and tests.
func PathStepText(op Operation) string { return formatOperation(op) }
