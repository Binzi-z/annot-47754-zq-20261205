# bootaudit: offline audit of a two-root rotation incident

`cmd/bootaudit` is a self-contained Windows Go (stdlib only) tool that audits
the measurement-station report:

> 测试区用两套根签名分批升级启动基线。首批机器换到新根之后，有台断电的机器仍能从旧根的备份加载已经撤回的模块。

It reads synthetic signature results, root generations, device recovery
records, module hashes, and monotonic counter values, enumerates **only**
crash-recoverable states, verifies which manifests can boot in each of them,
decides which modules are certainly forbidden, and returns the shortest legal
ledger path when a module is not.

## Build / run

```powershell
go test ./...
go run ./cmd/bootaudit -input task/rotate-crash.json
go run ./cmd/bootaudit -input task/rotate-crash.json -scale          # 1000 devices
go run ./cmd/bootaudit -input task/rotate-crash.json -json          # machine-readable
go run ./cmd/bootaudit -input task/rotate-crash.json -out report.json
```

Flags: `-scale-devices`, `-scale-batch`, `-scale-batch-switch`,
`-scale-seed`, `-scale-withdraw`, `-strict-withdrawal-floor`.

## Model (derived; nothing is hard-coded to the sample)

* **Roots.**  `roots` is the generation history.  A rotation only takes effect
  when `approvedRotation` names two distinct known generations (dual-root
  approval).  Until both approve, the machine stays on `roots[0]` and has no
  legal fallback.
* **Normal boot** accepts a manifest signed by the effective current root with
  a counter at least the durable counter.  A counter never regresses.
* **Recovery boot** (`前一套清单`) may read the *immediately previous*
  generation from the backup copy, only when the rotation was approved, and
  only with a counter within `0..backupCounter`.  A backup labelled with the
  old root but carrying a higher counter is rejected as unreachable.
* **Withdrawal ledger.**  Recovery blocks a module only if the recovered local
  ledger contains it.  That is exactly the incident: a crash that loses the
  ledger write resurrects the withdrawn module.  `-strict-withdrawal-floor`
  additionally rejects manifests at/after the withdrawal counter even without
  a local entry (stricter than the incident model, opt-in).
* **Per-generation baselines.**  `modulesByRoot` (JSON keys `"1"`, `"2"`)
  supplies what each root actually installed, so the old backup cannot carry a
  module that only the new root ships.

## Crash-recoverable states

The counter and the withdrawal ledger (and the rotation record) are in flight
with **different on-disk orders**.  A crash after `k` writes leaves exactly the
first `k` writes durable; no other combination is reachable.  With explicit
`crashCuts` those orders/points are audited; without them every permutation of
in-flight writes and every crash prefix is enumerated.  States with identical
durable contents are merged, so a state seen through both orders is not
double-counted.

## Verdicts

For each module, `alwaysForbidden` is true iff every accepted boot in every
crash-reachable state blocks it.  If false, `shortestReleasePath` is the
shortest legal sequence (writes → crash transition → boot) that actually
releases it from the current starting point; length 0 means the start state
already boots a manifest that releases it.  `-json` emits the full state /
manifest / verdict / path data.

## Small-model exhaustive check

`internal/audit/audit_test.go` compares the auditor against an independent
brute-force enumerator for every write order and crash prefix over
counter+withdrawal+rotation, across rotated/unrotated and ledger-present/
ledger-absent starting devices, low/high backup counters, and high-counter
backup material.  It also checks: rotation lost mid-crash (new root never
boots), old-root backup cannot carry a new-root-only module, and the
`alwaysForbidden` case where every ledger survives.

## 1000-device shared-root experiment

`-scale` places 1000 devices across a staggered upgrade batch (upgraded batches
vs a half-switched batch) and, within each, a landed-vs-lost withdrawal ledger
write, projecting every device onto a crash state the small model proved
reachable.  It reports boot-branch counts before/after the withdrawal, the
branches the withdrawal removes, how many devices' ledgers made it take effect,
how many can still release the module from a crash state, and the recomputed
scope (roots / manifests / modes / modules).  The run is deterministic for a
given `-scale-seed` and completes in well under a second.
