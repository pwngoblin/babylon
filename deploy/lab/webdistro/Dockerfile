# Apache and nginx from a Debian/Ubuntu archive, plus sshd for the credentialed oracle (#72).
# SNAPSHOT (Debian only), e.g. 20230904T000000Z, installs the packages as they were on that date instead of current ones.
ARG BASE=ubuntu:22.04
FROM ${BASE}
ARG SNAPSHOT=
RUN if [ -n "$SNAPSHOT" ]; then \
      rm -f /etc/apt/sources.list.d/debian.sources; \
      printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s bookworm main\ndeb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/%s bookworm-security main\n' "$SNAPSHOT" "$SNAPSHOT" > /etc/apt/sources.list; \
    fi \
 && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server sudo apache2 nginx \
 && rm -rf /var/lib/apt/lists/* \
 && sed -i 's/listen 80 default_server;/listen 8080 default_server;/; s/listen \[::\]:80 default_server;/listen [::]:8080 default_server;/' /etc/nginx/sites-available/default \
 && mkdir -p /run/sshd && useradd -m -s /bin/bash audit && echo 'audit:labpass123' | chpasswd
CMD ["sh", "-c", "apache2ctl start && nginx && exec /usr/sbin/sshd -D -e"]
