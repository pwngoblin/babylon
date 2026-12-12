# Heartbleed (CVE-2014-0160) for nse-vulns: OpenSSL 1.0.1f, the last release before the fix, built from the official
# source archive and serving `openssl s_server -www` (heartbeat extension on by default in 1.0.1f). Downloaded in a
# modern stage (jessie's CA bundle is too old for openssl.org), compiled on jessie, whose gcc still builds 1.0.1.
FROM alpine:3.20 AS src
RUN apk add --no-cache curl openssl \
 && curl -fsSL -o /openssl.tar.gz https://www.openssl.org/source/old/1.0.1/openssl-1.0.1f.tar.gz \
 && echo "6cc2a80b17d64de6b7bac985745fdaba971d54ffd7d38d3556f998d7c0c9cb5a  /openssl.tar.gz" | sha256sum -c - \
 && mkdir /out \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=heartbleed.lab" -keyout /out/key.pem -out /out/cert.pem

FROM debian/eol:jessie
RUN apt-get update && apt-get install -y --no-install-recommends build-essential perl && rm -rf /var/lib/apt/lists/*
COPY --from=src /openssl.tar.gz /tmp/
RUN cd /tmp && tar xzf openssl.tar.gz && cd openssl-1.0.1f \
 && ./config no-shared --prefix=/opt/openssl && make depend >/dev/null && make >/dev/null && make install_sw >/dev/null \
 && rm -rf /tmp/openssl*
COPY --from=src /out/ /tls/
EXPOSE 443
CMD ["/opt/openssl/bin/openssl", "s_server", "-accept", "443", "-cert", "/tls/cert.pem", "-key", "/tls/key.pem", "-www"]
