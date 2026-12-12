# Deliberately weak TLS for the granular TLS findings: nginx on Debian jessie (OpenSSL 1.0.1t), which still implements
# SSLv3, RC4, 3DES, NULL and anonymous suites (export suites were compiled out in 1.0.1s; the heartbleed service shows FREAK).
# The certificate (self-signed, SHA-1, RSA 1024) and a 1024-bit Diffie-Hellman group are made in a modern stage.
FROM alpine:3.20 AS keys
RUN apk add --no-cache openssl && mkdir /out \
 && openssl req -x509 -newkey rsa:1024 -sha1 -nodes -days 3650 -subj "/CN=weak-tls.lab" -keyout /out/key.pem -out /out/cert.pem \
 && openssl dhparam -out /out/dh1024.pem 1024

FROM debian/eol:jessie
RUN apt-get update && apt-get install -y --no-install-recommends nginx-light && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/nginx/sites-enabled/default
COPY --from=keys /out/ /etc/nginx/tls/
COPY default.conf /etc/nginx/conf.d/default.conf
CMD ["nginx", "-g", "daemon off;"]
