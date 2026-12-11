# Lab target for the credentialed SQL Server audit (MS-001..008). SQL Server 2022 is x86-64 only: on Apple silicon
# Docker runs it under emulation (slow to start, about a minute).
FROM --platform=linux/amd64 mcr.microsoft.com/mssql/server:2022-latest
ENV ACCEPT_EULA=Y MSSQL_SA_PASSWORD=Lab-Passw0rd!
COPY --chmod=0755 entrypoint.sh /usr/local/bin/lab-entrypoint.sh
COPY setup.sql /usr/local/share/lab-setup.sql
ENTRYPOINT ["/usr/local/bin/lab-entrypoint.sh"]
