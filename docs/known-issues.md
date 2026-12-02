# Known issues

## Nuclei hangs when it is built with Go 1.27

**Symptom.** A scan sits in the `nuclei-detect` or `nuclei-scan` stage, the job fails with "nuclei stalled ... the tool looks
stuck on this machine", and Nuclei-dependent expectations in the lab gate are skipped ("needs nuclei"). `babylon doctor` shows
`[warn] nuclei  build: ...`. Running Nuclei by hand prints `WARNING: sonic/ast only supports (go1.17~1.26 ...)` on every start,
and templates such as `wordpress-importer` run until killed with almost no CPU.

**Cause (found 2026-12-02).** Nuclei v3.11.1 depends on the sonic JSON library, which does not support Go 1.27 and falls back in a
way that hangs on ordinary templates. A Nuclei built with Go 1.27 (the Homebrew bottle on the dev Mac, and `go install` with this
repository's toolchain on CI) is affected; the same release built with `GOTOOLCHAIN=go1.26.0` is not: on the lab,
`wordpress-importer` finishes in 0.15 s instead of hanging past 120 s. It is not machine-specific: CI and the dev Mac stalled
identically. Earlier notes here (batch size, concurrency, "a worker group whose workers no longer exist") described the symptom,
not the cause.

**Fix.** Install a Nuclei built with Go 1.26 or older:
`GOTOOLCHAIN=go1.26.0 go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1` (an explicit, pinned version). The lab
gate installs it this way. `babylon doctor` warns when it sees the sonic warning, because the self-test passes on a bad build.

**What Babylon does when it happens anyway.** Templates run in batches with a deadline each; a batch that stalls is split until the
stuck template is isolated and skipped (listed in the scan coverage as `nuclei-stalled-templates`); after four stalls in a row, or
5 minutes lost in one job, the job fails with a message naming the templates and targets. Everything that does not use Nuclei
(Nmap, native checks, CVE matching, credentialed audits, reports) is unaffected.

**Separate, smaller issue.** Even with a working Nuclei, `wordpress-plugin-detect` needs about 56 s on the lab's five web targets
(CPU-bound regexes), while the batch deadline for one template over five targets is 45 s, so it can still be reported as a stall.

## Windows

The Windows CI job builds, vets and runs the tests on a real Windows runner and is a blocking check. It has been green on
every run since 2026-12-01. Two problems listed here earlier are fixed: the process-group kill test now uses native tools
(`cmd` and `ping`) and passes in about a second, and the pinned-host-key permission assertion is unix-only.

What is still not proven on Windows:
- The scan pipeline tests use `#!/bin/sh` scripts as stand-ins for `nmap` and `nuclei`, so about a dozen tests are skipped
  there (`t.Skip("Windows: fake ... is a shell script")` in `internal/scan`, `internal/cli` and `internal/web`). A green
  Windows job therefore means "builds, and everything except the nmap/nuclei pipeline passes". The fix is to replace the
  scripts with a Go helper (the test binary re-executed under the tool's name).
- The Windows binary has never scanned a real network, and the WinRM audit has never run against a real Windows host.
