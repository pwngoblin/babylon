-- Nuclei's stalled-template note used its target ("10.0.0.5:8080") as the host, so assets named "address:port"
-- appeared in the asset list. Move what refers to them onto the host itself, then remove them if nothing else does.
INSERT OR IGNORE INTO asset(address, first_seen, last_seen)
  SELECT DISTINCT substr(address, 1, instr(address, ':') - 1), first_seen, last_seen FROM asset
  WHERE address GLOB '[0-9]*.[0-9]*.[0-9]*.[0-9]*:[0-9]*';
UPDATE OR IGNORE check_run SET asset_id = (
    SELECT h.id FROM asset s JOIN asset h ON h.address = substr(s.address, 1, instr(s.address, ':') - 1)
    WHERE s.id = check_run.asset_id)
  WHERE asset_id IN (SELECT id FROM asset WHERE address GLOB '[0-9]*.[0-9]*.[0-9]*.[0-9]*:[0-9]*');
DELETE FROM check_run
  WHERE asset_id IN (SELECT id FROM asset WHERE address GLOB '[0-9]*.[0-9]*.[0-9]*.[0-9]*:[0-9]*');
DELETE FROM asset
WHERE address GLOB '[0-9]*.[0-9]*.[0-9]*.[0-9]*:[0-9]*'
  AND NOT EXISTS (SELECT 1 FROM finding WHERE asset_id = asset.id)
  AND NOT EXISTS (SELECT 1 FROM service WHERE asset_id = asset.id)
  AND NOT EXISTS (SELECT 1 FROM host_observation WHERE asset_id = asset.id)
  AND NOT EXISTS (SELECT 1 FROM config_check_result WHERE asset_id = asset.id)
  AND NOT EXISTS (SELECT 1 FROM audit_session WHERE asset_id = asset.id)
  AND NOT EXISTS (SELECT 1 FROM package WHERE asset_id = asset.id)
  AND NOT EXISTS (SELECT 1 FROM os_patch WHERE asset_id = asset.id)
  AND NOT EXISTS (SELECT 1 FROM kb WHERE asset_id = asset.id)
  AND NOT EXISTS (SELECT 1 FROM remediation WHERE asset_id = asset.id);
