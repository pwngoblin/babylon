#!/bin/bash
# Lab users in the FREEPDB1 pluggable database (password Lab-Passw0rd unless noted). Expected with BABAUDIT:
# OR-001 fail (encryption not required), OR-002 fail (SCOTT/tiger open), OR-003 fail (PUBLIC EXECUTE on UTL_*, the
# default), OR-004 fail (DEFAULT profile defaults), OR-005 fail (OPS, OPS2), OR-006 fail (no unified policy enabled
# in the PDB), OR-007 pass (remote_os_authent no longer exists). LOWPRIV can log in and read nothing.
sqlplus -s "sys/${ORACLE_PASSWORD}@//localhost/FREEPDB1 as sysdba" <<'SQL'
whenever sqlerror exit failure
create user babaudit identified by "Lab-Passw0rd";
grant create session, select_catalog_role, audit_viewer to babaudit;
grant select on sys.dba_users_with_defpwd to babaudit;
create user lowpriv identified by "Lab-Passw0rd";
grant create session to lowpriv;
create user ops identified by "Lab-Passw0rd";
grant dba to ops;
create user ops2 identified by "Lab-Passw0rd";
grant dba to ops2;
create user scott identified by tiger;
grant create session to scott;
SQL
