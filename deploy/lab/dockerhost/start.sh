#!/bin/sh
# sshd in the background, dockerd in the foreground. Lab images (IMAGES, space-separated) are pulled once dockerd is up.
/usr/sbin/sshd
(
  for i in $(seq 60); do docker info >/dev/null 2>&1 && break; sleep 1; done
  for img in $IMAGES; do docker pull -q "$img" >/dev/null 2>&1 || echo "pull failed: $img"; done
  [ -n "$RUN" ] && docker run -d --name app "$RUN" sleep infinity >/dev/null
) &
exec dockerd-entrypoint.sh dockerd --host=unix:///var/run/docker.sock
