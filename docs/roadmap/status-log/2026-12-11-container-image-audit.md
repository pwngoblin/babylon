# Container image audit on credentialed Linux hosts (#147, 2026-12-11)

**Decision (option b of the issue, without root):** read each image's package database from the archive that
`docker image save sha256:<digest>` streams over the SSH session, parsed by Babylon in memory. Chosen over reading
`/var/lib/docker/overlay2` (needs root, and Docker 29's containerd image store keeps layers elsewhere) and over
importing another scanner's results (an extra tool). Nothing is unpacked on the host and no container is created.

**Read-only by construction**
- Listing is one fixed allowlisted command (`docker image ls -q --no-trunc | sort -u | xargs -r docker image inspect`),
  tested for read-only subcommands only.
- The only per-image command is `docker image save sha256:<64 hex>`, accepted by `IsImageSave` and nothing else. It
  is not in the Run allowlist: only the new `Streamer.Stream` runs it, and the SSH and local streamers refuse any other
  string before touching the connection (tested, including injection attempts). Image names never reach a shell.
- Never through sudo: the account needs the docker group, as the running-container checks already do.
- Opt-in: `--audit-images` (credentialed only); `--image-max-mb` (default 2048) skips big images; at most 25 images per
  host, 5 minutes each, and the host's audit timeout grows by that budget only when enabled.

**Reading:** Docker legacy and OCI layouts, plain and gzip layers (zstd is reported as unsupported), symlinked layer
paths, whiteouts and opaque directories, `/etc/os-release` symlinks. Packages from `/var/lib/dpkg/status`,
distroless `status.d/`, and `/lib/apk/db/installed`; RPM images are reported "not read yet". Matching is the host
audit's (`MatchPackages`). Findings: family "Container image", title "... in image NAME", product
"openssl (image NAME)" so root-cause groups stay per image, a rebuild remediation, and the running containers using it.

**Verified** on `deploy/lab/dockerhost` (Docker 29.1 in Docker, containerd snapshotter, OCI archives with gzip layers),
user `audit` in the docker group, no sudo: 4 of 4 images read in 8 s, 313 findings. Package lists matched the package
manager inside a container of the same image exactly: debian:12.0 88/88, nginx:1.25.0 142/142 (6 layers),
alpine:3.18.0 15/15. The current distroless base image (14 layers, status.d) has 12 openssl findings: its libssl3
3.0.20-1~deb12u2 is behind Debian 12's 3.0.22-1~deb12u2 (checked with apt-cache in debian:12), so they are real.

**Score:** unchanged (Credentialed Linux stays 90; images are a new capability under the same row). Not done: RPM
images (needs an rpmdb.sqlite / BerkeleyDB reader), zstd layers, the legacy overlay2 Docker engine (should work, the
archive format is the same; not run here), Podman.
