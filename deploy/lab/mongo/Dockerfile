# Lab target for the credentialed MongoDB audit (MG-001..005): access control on, TLS required (self-signed
# certificate from a throwaway CA made at build time; MongoDB 8 needs a CA file, lab use only), every interface bound, server-side JavaScript left at its default.
FROM mongo:8.0
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
 && cd /etc && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=babylon-lab-ca" -keyout mongo-ca.key -out mongo-ca.crt \
 && openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout mongo-lab.key -out mongo-lab.csr \
 && openssl x509 -req -in mongo-lab.csr -CA mongo-ca.crt -CAkey mongo-ca.key -CAcreateserial -days 3650 -out mongo-lab.crt \
 && cat mongo-lab.key mongo-lab.crt > mongo-lab.pem && rm mongo-ca.key mongo-lab.csr \
 && chown mongodb mongo-lab.pem && chmod 600 mongo-lab.pem
COPY users.js /docker-entrypoint-initdb.d/users.js
ENV MONGO_INITDB_ROOT_USERNAME=admin MONGO_INITDB_ROOT_PASSWORD=lab
CMD ["mongod", "--bind_ip_all", "--tlsMode", "requireTLS", "--tlsCertificateKeyFile", "/etc/mongo-lab.pem", "--tlsCAFile", "/etc/mongo-ca.crt", "--tlsAllowConnectionsWithoutCertificates"]
