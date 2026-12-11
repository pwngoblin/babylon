-- Lab state for the SQL Server audit. Expected results with the audit login: MS-001 fail (encryption not forced),
-- MS-002 fail (sa enabled), MS-003 fail (legacy, test), MS-004 pass (xp_cmdshell and OLE automation do not exist on
-- SQL Server for Linux: error 15392), MS-005 fail (ad hoc distributed queries, cross db ownership chaining),
-- MS-006 fail (mixed mode), MS-007 fail (sa, ops, BUILTIN\Administrators), MS-008 unknown (needs CONTROL SERVER);
-- MS-008 with sa: fail (legacy blank, test same as name). Idempotent: the container may restart.
SET NOCOUNT ON;
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
EXEC sp_configure 'Ad Hoc Distributed Queries', 1;
EXEC sp_configure 'cross db ownership chaining', 1; RECONFIGURE;
IF SUSER_ID('audit') IS NULL CREATE LOGIN audit WITH PASSWORD = 'Lab-Passw0rd!';
GRANT VIEW ANY DEFINITION TO audit;  -- the least privilege Babylon documents
IF SUSER_ID('lowpriv') IS NULL CREATE LOGIN lowpriv WITH PASSWORD = 'Lab-Passw0rd!';  -- sees only itself and sa
IF SUSER_ID('ops') IS NULL CREATE LOGIN ops WITH PASSWORD = 'Lab-Passw0rd!';
ALTER SERVER ROLE sysadmin ADD MEMBER ops;
IF SUSER_ID('legacy') IS NULL CREATE LOGIN legacy WITH PASSWORD = '', CHECK_POLICY = OFF;
IF SUSER_ID('test') IS NULL CREATE LOGIN test WITH PASSWORD = 'test', CHECK_POLICY = OFF;
