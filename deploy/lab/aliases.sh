#!/bin/sh
# Give every credentialed-audit lab container its own loopback address (127.0.0.2 ... 127.0.0.8), so findings with
# the same CVE and package on two lab hosts stay separate findings (they share an identity when the address is the
# same). Run once per boot, then start the lab:
#   sudo sh deploy/lab/aliases.sh        # macOS: adds the lo0 aliases (Linux needs nothing: 127.0.0.0/8 is local)
#   sh deploy/lab/aliases.sh env > deploy/lab/.env
#   docker compose -f deploy/lab/docker-compose.yml up -d
# Without the .env file the containers bind 127.0.0.1 as before.
set -eu
hosts="UBUNTU:2 DEBIAN:3 ALPINE:4 ROCKY:5 UBUNTU_JAMMY:6 DEBIAN_OLD:7 ALPINE_316:8"
case "${1:-alias}" in
  env)
    for h in $hosts; do echo "LAB_SSH_${h%%:*}_ADDR=127.0.0.${h##*:}"; done ;;
  alias)
    if [ "$(uname)" = Darwin ]; then
      for h in $hosts; do ifconfig lo0 alias "127.0.0.${h##*:}" up; done
    fi
    for h in $hosts; do echo "LAB_SSH_${h%%:*}_ADDR=127.0.0.${h##*:}"; done ;;
  remove)
    if [ "$(uname)" = Darwin ]; then
      for h in $hosts; do ifconfig lo0 -alias "127.0.0.${h##*:}" 2>/dev/null || true; done
    fi ;;
  *) echo "usage: aliases.sh [alias|env|remove]" >&2; exit 2 ;;
esac
