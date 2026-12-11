## Windows CI: the scan pipeline tests run there too (2026-12-11, #55)
**Why.** The Windows job was already blocking and green, but 20 tests in `internal/scan`, `internal/cli` and `internal/web` were skipped there: their fake `nmap` and `nuclei` were `#!/bin/sh` scripts. A green Windows job meant "builds, and everything except the scan pipeline passes".

**What.** `internal/testutil/faketool`: the fake is a small Go program (`cmd/faketool`), built once per test process and linked or copied under the tool's name (`nmap.exe` on Windows), with a JSON spec next to it. The spec covers every behaviour the scripts had: sweep/scan fixtures, failure, the rescue call, the firewall probe, "empty for the first N calls", generated hosts for the scale test, and for nuclei the recorded inputs, detect versus scan output, a hang, and a plain exit. All 20 skips are removed, including the scale test's.

**Why not the test binary itself.** That was the first version. A `-race` test binary takes about a second to start, which is the whole one-second Nuclei deadline two stall tests set, so healthy batches "stalled". The dedicated stand-in starts in milliseconds; the `internal/scan` tests got faster too (94 s to 44 s with `-race`).

**Checked.** macOS with `-race`: all pass. `GOOS=windows go vet ./...` is clean and the stand-in builds for Windows. The real proof is the Windows CI run on this PR. Progress table unchanged; the Proof/CI row moves only when that run and two more are green.
