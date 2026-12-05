// Command bootaudit performs an offline audit of a measurement-station root
// rotation.  It reads synthetic signature results, root generations, device
// recovery records, module hashes and monotonic counter values, enumerates
// only crash-recoverable states, verifies which manifests can boot, decides
// whether any module is certainly forbidden, and optionally runs the
// 1000-device scale experiment.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"example.invalid/annot-47754/internal/audit"
)

func main() {
	var (
		inputPath = flag.String("input", "", "path to the JSON audit input (required; use - for stdin)")
		outPath   = flag.String("out", "", "write the JSON report to this path instead of stdout text")
		asJSON    = flag.Bool("json", false, "emit the JSON report to stdout")
		scale     = flag.Bool("scale", false, "run the 1000-device shared-root scale experiment")
		devices   = flag.Int("scale-devices", 1000, "number of devices in the scale experiment")
		batch     = flag.Int("scale-batch", 0, "devices per upgrade batch (0 = 10%% of the fleet)")
		shift     = flag.Int("scale-batch-switch", 0, "batch index that is mid-upgrade (0 = auto)")
		seed      = flag.Int64("scale-seed", 1, "deterministic seed for the scale experiment")
		withdraw  = flag.String("scale-withdraw", "", "module withdrawn in the scale experiment (default: first withdrawal)")
		strict    = flag.Bool("strict-withdrawal-floor", false, "also reject manifests at/after the withdrawal counter even without a persisted ledger entry")
	)
	flag.Parse()

	auditIn := &audit.Input{EnforceWithdrawalFloor: *strict}
	if *inputPath == "" {
		fmt.Fprintln(os.Stderr, "bootaudit: -input is required")
		os.Exit(2)
	}
	if err := audit.ReadInput(*inputPath, auditIn); err != nil {
		fmt.Fprintln(os.Stderr, "bootaudit:", err)
		os.Exit(2)
	}

	var scaleIn *audit.ScaleInput
	if *scale {
		scaleIn = &audit.ScaleInput{
			Devices:        *devices,
			Seed:           *seed,
			BatchSize:      *batch,
			BatchSwitch:    *shift,
			WithdrawModule: *withdraw,
		}
	}

	started := time.Now()
	rep, err := audit.Run(auditIn, scaleIn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bootaudit:", err)
		os.Exit(1)
	}
	rep.ElapsedMillis = time.Since(started).Milliseconds()

	if *outPath != "" || *asJSON {
		payload, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "bootaudit: marshal:", err)
			os.Exit(1)
		}
		if *outPath != "" {
			if err := os.WriteFile(*outPath, payload, 0o644); err != nil {
				fmt.Fprintln(os.Stderr, "bootaudit: write:", err)
				os.Exit(1)
			}
		}
		if *asJSON || *outPath == "" {
			fmt.Println(string(payload))
		}
		if *outPath != "" {
			fmt.Fprintf(os.Stderr, "bootaudit: wrote %s\n", *outPath)
		}
	} else {
		fmt.Print(rep.String())
	}
}
