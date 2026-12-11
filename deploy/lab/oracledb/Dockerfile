# Lab target for the credentialed Oracle audit (OR-001..007): Oracle Database 23 Free (arm64 and x86-64) with its
# default hardening gaps left as they are, a sample account with its default password and two extra DBAs.
FROM gvenzl/oracle-free:23-slim
ENV ORACLE_PASSWORD=Lab-Passw0rd
COPY --chmod=0755 setup.sh /container-entrypoint-initdb.d/setup.sh
