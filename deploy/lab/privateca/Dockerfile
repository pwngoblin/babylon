# HTTPS with a certificate from a private CA (root -> issuing CA -> leaf): modern TLS, valid dates, a full chain, but a
# root no client trusts. tls-trust must report it; nothing else about its TLS is wrong.
FROM alpine:3.20 AS keys
RUN apk add --no-cache openssl && mkdir /out && cd /out \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=Babylon Lab Root CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout root.key -out root.pem \
 && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=Babylon Lab Issuing CA" -keyout int.key -out int.csr \
 && printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > int.ext \
 && openssl x509 -req -in int.csr -CA root.pem -CAkey root.key -CAcreateserial -days 3650 -sha256 -extfile int.ext -out int.pem \
 && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=app.lab" -keyout leaf.key -out leaf.csr \
 && printf 'subjectAltName=DNS:app.lab,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > leaf.ext \
 && openssl x509 -req -in leaf.csr -CA int.pem -CAkey int.key -CAcreateserial -days 825 -sha256 -extfile leaf.ext -out leaf.pem \
 && cat leaf.pem int.pem > chain.pem

FROM nginx:1.27-alpine
COPY --from=keys /out/chain.pem /out/leaf.key /etc/nginx/tls/
RUN printf 'server {\n listen 443 ssl;\n ssl_certificate /etc/nginx/tls/chain.pem;\n ssl_certificate_key /etc/nginx/tls/leaf.key;\n ssl_protocols TLSv1.2 TLSv1.3;\n location / { return 200 "private ca lab\\n"; }\n}\n' > /etc/nginx/conf.d/default.conf
