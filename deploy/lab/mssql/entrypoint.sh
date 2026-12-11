#!/bin/bash
# Start SQL Server, apply the lab setup once it answers, then stay in the foreground with it.
/opt/mssql/bin/sqlservr &
pid=$!
for _ in $(seq 1 120); do
  if /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -Q "SELECT 1" >/dev/null 2>&1; then
    /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -b -i /usr/local/share/lab-setup.sql && echo "LAB SETUP DONE"
    break
  fi
  sleep 2
done
wait $pid
