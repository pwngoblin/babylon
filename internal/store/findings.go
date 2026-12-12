package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"babylon/internal/model"
)

// AssetID returns the id of an asset by address, creating a minimal row if the
// asset has not been seen (e.g. a finding for a host the sweep missed).
func (s *Store) AssetID(ctx context.Context, address string) (int64, error) {
	var id int64
	err := s.W.Do(ctx, func(tx *sql.Tx) error {
		var err error
		id, err = assetID(tx, address)
		return err
	})
	return id, err
}

func assetID(tx *sql.Tx, address string) (int64, error) {
	address = hostOnly(address)
	var id int64
	err := tx.QueryRow(`SELECT id FROM asset WHERE address=?`, address).Scan(&id)
	if err == nil {
		return id, nil
	}
	if err != sql.ErrNoRows {
		return 0, err
	}
	now := ts(time.Now())
	r, err := tx.Exec(`INSERT INTO asset(address,first_seen,last_seen) VALUES(?,?,?)`, address, now, now)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

// hostOnly strips a port an engine left on an IP address ("10.0.0.5:8080"): an asset is a host. Host names and bare
// IPv6 addresses are kept as given.
func hostOnly(address string) string {
	if h, _, err := net.SplitHostPort(address); err == nil && net.ParseIP(h) != nil {
		return h
	}
	return address
}

// RecordFinding stores a finding detection for a scan. Findings are global by
// fingerprint; when several engines (or repeated results from one template)
// report the same fingerprint, the finding keeps the strongest confidence and
// worst severity, CVEs are unioned, and each detection is kept as an occurrence
// with its own evidence. Idempotent for retried jobs.
func (s *Store) RecordFinding(ctx context.Context, scanID int64, f model.Finding) error {
	if f.Fingerprint == "" || f.Address == "" || f.Title == "" {
		return fmt.Errorf("finding needs fingerprint, address and title")
	}
	if f.Confidence == "" {
		f.Confidence = model.ConfFirm
	}
	if f.Detection == "" {
		f.Detection = "behaviour"
	}
	if model.SeverityRank(f.Severity) == 0 {
		f.Severity = "info"
	}
	return s.W.Do(ctx, func(tx *sql.Tx) error {
		aid, err := assetID(tx, f.Address)
		if err != nil {
			return err
		}
		var (
			fid                      int64
			curSev, curConf, curDesc string
			curSyn, curRem, curSol   sql.NullString
			curDet                   string
			curCVSS                  sql.NullFloat64
			curVec                   sql.NullString
		)
		var curTitle, curVer string
		err = tx.QueryRow(`SELECT id,severity,confidence,COALESCE(description,''),synopsis,remediation,solution_type,cvss_score,cvss_vector,detection,title,COALESCE(version,'')
			FROM finding WHERE fingerprint=?`, f.Fingerprint).Scan(&fid, &curSev, &curConf, &curDesc, &curSyn, &curRem, &curSol, &curCVSS, &curVec, &curDet, &curTitle, &curVer)
		switch {
		case err == sql.ErrNoRows:
			r, err := tx.Exec(`INSERT INTO finding(fingerprint,asset_id,port,proto,title,family,severity,cvss_score,cvss_vector,epss,
				synopsis,description,remediation,solution_type,confidence,detection,first_seen_scan,product,version)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				f.Fingerprint, aid, nullInt(f.Port), nullable(f.Proto), f.Title, nullable(f.Family), f.Severity,
				nullFloat(f.CVSS), nullable(f.CVSSVector), nullFloat(f.EPSS), nullable(f.Synopsis), nullable(f.Description),
				nullable(f.Remediation), nullable(f.Solution), f.Confidence, f.Detection, scanID, nullable(f.Product), nullable(f.Version))
			if err != nil {
				return err
			}
			if fid, err = r.LastInsertId(); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			sev, conf := curSev, curConf
			detection := ""
			// A finding row outlives scans, but its severity, confidence and detection describe the latest scan that
			// saw it: the first report of this finding in a scan replaces the values left by earlier scans, and later
			// reports in the same scan merge upwards. Otherwise a fix that lowers confidence (a vendor range, a
			// backport caveat) never reaches findings that already exist (#136).
			var seenThisScan bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM finding_occurrence WHERE finding_id=? AND scan_id=?)`, fid, scanID).Scan(&seenThisScan); err != nil {
				return err
			}
			rowDet := curDet // what the stored text came from, before this report
			if !seenThisScan {
				sev, conf, detection = f.Severity, f.Confidence, f.Detection
				curConf, curDet = f.Confidence, f.Detection
				// Its CVE list too: a grouped finding (one fingerprint, many CVEs) would otherwise keep CVEs that newer
				// advisory data or a corrected matcher no longer reports. Later reports in the same scan add to it.
				if len(f.CVEs) > 0 {
					if _, err := tx.Exec(`DELETE FROM finding_cve WHERE finding_id=?`, fid); err != nil {
						return err
					}
				}
			}
			if model.SeverityRank(f.Severity) > model.SeverityRank(sev) {
				sev = f.Severity
			}
			if model.ConfidenceRank(f.Confidence) > model.ConfidenceRank(conf) {
				conf, detection = f.Confidence, f.Detection
			}
			// A version-derived finding corroborated by an independent behavioural
			// check (a probe or template that saw the vulnerable behaviour) is confirmed.
			firm := model.ConfidenceRank(model.ConfFirm)
			if (curDet == "version" && f.Detection == "behaviour" && model.ConfidenceRank(f.Confidence) >= firm) ||
				(curDet == "behaviour" && f.Detection == "version" && model.ConfidenceRank(curConf) >= firm) {
				conf = model.ConfConfirmed
			}
			// The same CVE found two ways on one port (a version match and a check that read the configuration or saw the
			// behaviour) is one finding. Its text comes from the stronger, non-version report: "SSH Terrapin Prefix
			// Truncation Weakness" with the algorithms that prove it, not "CVE-2023-48795: OpenSSH 8.4".
			// The same non-CVE issue reported by Babylon's own check and by a Nuclei template (correlate's canonical keys)
			// takes the check's text, whichever engine ran first: it is written for the finding and carries the
			// evidence, and the name no longer depends on stage order (lab run 6: Grafana, Docker, Jupyter, ...).
			nativeOverTemplate := false
			if f.Engine == "native" && len(f.CVEs) == 0 && f.Detection != "version" && rowDet != "version" {
				var hasNative bool
				if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM finding_occurrence WHERE finding_id=? AND engine='native')`, fid).Scan(&hasNative); err != nil {
					return err
				}
				nativeOverTemplate = !hasNative
			}
			if nativeOverTemplate || (f.Detection != "version" && rowDet == "version" &&
				(!seenThisScan || model.ConfidenceRank(f.Confidence) > model.ConfidenceRank(curConf))) {
				if _, err := tx.Exec(`UPDATE finding SET title=?, family=COALESCE(?,family), synopsis=COALESCE(?,synopsis),
					description=COALESCE(?,description), remediation=COALESCE(?,remediation) WHERE id=?`,
					f.Title, nullable(f.Family), nullable(f.Synopsis), nullable(f.Description), nullable(f.Remediation), fid); err != nil {
					return err
				}
				if _, err := tx.Exec(`DELETE FROM finding_snapshot WHERE finding_id=? AND scan_id=?`, fid, scanID); err != nil {
					return err
				}
				if f.Synopsis != "" {
					curSyn = sql.NullString{String: f.Synopsis, Valid: true}
				}
				if f.Remediation != "" {
					curRem = sql.NullString{String: f.Remediation, Valid: true}
				}
				if f.Description != "" {
					curDesc = f.Description
				}
				curTitle = f.Title
			}
			// Version-based findings name the product and version in their text. If this scan saw a different one than
			// the stored row (the host was upgraded and is still affected, or another server now answers on the port),
			// keep this scan's text for this scan only: the first report in the scan wins (INSERT OR IGNORE). Package
			// findings did this from the start; network ones did not, and the Vulhub baseline showed MySQL 5.5.23 CVEs
			// titled "MariaDB 5.5.5-10.5.29" and SambaCry on Samba 4.6.3 titled "Samba smbd 4", text from an
			// earlier scan of a different server on the same port.
			// Pack checks on banners (end-of-life rules) carry the version only in their title: a changed title is
			// enough. The lab showed "Unsupported Elasticsearch 1.4.2" for a 6.8.23 server, text from a baseline scan.
			if (f.Engine == "audit" || f.Detection == "version") && ((f.Version != "" && f.Version != curVer) || f.Title != curTitle) &&
				!(seenThisScan && rowDet != "version" && f.Detection == "version") { // a stronger report named it in this scan
				if _, err := tx.Exec(`INSERT OR IGNORE INTO finding_snapshot(finding_id,scan_id,title,synopsis,description,remediation,product,version)
					VALUES(?,?,?,?,?,?,?,?)`, fid, scanID, f.Title, nullable(f.Synopsis), nullable(f.Description), nullable(f.Remediation), nullable(f.Product), nullable(f.Version)); err != nil {
					return err
				}
			}
			if f.Product != "" {
				if _, err := tx.Exec(`UPDATE finding SET product=COALESCE(product,?), version=COALESCE(version,?) WHERE id=?`, f.Product, nullable(f.Version), fid); err != nil {
					return err
				}
			}
			cvss, vec := curCVSS, curVec
			if f.CVSS != nil && (!cvss.Valid || *f.CVSS > cvss.Float64) {
				cvss, vec = sql.NullFloat64{Float64: *f.CVSS, Valid: true}, sql.NullString{String: f.CVSSVector, Valid: f.CVSSVector != ""}
			}
			keep := func(cur sql.NullString, n string) any {
				if cur.Valid && cur.String != "" {
					return cur.String
				}
				return nullable(n)
			}
			if _, err := tx.Exec(`UPDATE finding SET severity=?, confidence=?, detection=COALESCE(NULLIF(?,''),detection),
				cvss_score=?, cvss_vector=?, synopsis=?, description=?, remediation=?, solution_type=? WHERE id=?`,
				sev, conf, detection, cvss, vec, keep(curSyn, f.Synopsis),
				keep(sql.NullString{String: curDesc, Valid: curDesc != ""}, f.Description),
				keep(curRem, f.Remediation), keep(curSol, f.Solution), fid); err != nil {
				return err
			}
		}
		for _, c := range f.CVEs {
			c = strings.ToUpper(strings.TrimSpace(c))
			if c == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO finding_cve(finding_id,cve_id) VALUES(?,?)`, fid, c); err != nil {
				return err
			}
		}
		for _, w := range f.CWEs {
			w = strings.ToUpper(strings.TrimSpace(w))
			if w == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO finding_cwe(finding_id,cwe) VALUES(?,?)`, fid, w); err != nil {
				return err
			}
		}
		if len(f.CVEs) > 0 { // threat-intel enrichment from the local feeds
			if _, err := tx.Exec(`UPDATE finding SET
				kev = EXISTS(SELECT 1 FROM finding_cve fc JOIN kev k ON k.cve_id=fc.cve_id WHERE fc.finding_id=finding.id),
				epss = (SELECT MAX(e.score) FROM finding_cve fc JOIN epss e ON e.cve_id=fc.cve_id WHERE fc.finding_id=finding.id),
				`+exploitSourcesExpr+`,
				cvss_score = COALESCE(cvss_score, (SELECT MAX(c.cvss_v3) FROM finding_cve fc JOIN cve c ON c.cve_id=fc.cve_id WHERE fc.finding_id=finding.id))
				WHERE id=?`, fid); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`INSERT INTO finding_occurrence(finding_id,scan_id,engine,engine_ref,evidence,raw_ref) VALUES(?,?,?,?,?,?)
			ON CONFLICT(finding_id,scan_id,engine,engine_ref) DO UPDATE SET
			  evidence = CASE
			    WHEN excluded.evidence IS NULL OR excluded.evidence='' THEN finding_occurrence.evidence
			    WHEN finding_occurrence.evidence IS NULL OR finding_occurrence.evidence='' THEN excluded.evidence
			    WHEN instr(finding_occurrence.evidence, excluded.evidence) > 0 THEN finding_occurrence.evidence
			    ELSE substr(finding_occurrence.evidence || char(10) || excluded.evidence, 1, 16384) END,
			  raw_ref = COALESCE(excluded.raw_ref, finding_occurrence.raw_ref)`,
			fid, scanID, f.Engine, f.EngineRef, nullable(f.Evidence), nullable(f.RawRef))
		return err
	})
}

func nullInt(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func nullFloat(f *float64) any {
	if f == nil {
		return nil
	}
	return *f
}

// FindingRow is a finding as seen in one scan.
type FindingRow struct {
	ID          int64
	Address     string
	Port        int
	Proto       string
	Title       string
	Family      string
	Severity    string
	CVSS        *float64
	EPSS        *float64
	Product     string
	Version     string
	CVEs        []string
	CWEs        []string // weakness classes of the CVEs (from NVD), sorted and distinct
	KEV         bool
	Exploits    []string // public exploit sources: exploitdb, metasploit
	Synopsis    string
	Description string
	Remediation string
	Confidence  string
	Detection   string
	Engines     []string
	Evidence    string
	Criticality int     // asset criticality 1 (low) to 4 (critical); 2 is the default
	Triage      *Triage // set when a decision exists (check Active: an expired one no longer hides the finding)
}

// ListFindings returns findings present in a scan, filtered to at least
// minConfidence ("" = everything is returned; nothing is ever deleted by
// filtering). Order: severity, KEV, CVSS, then host.
func (s *Store) ListFindings(ctx context.Context, scanID int64, minConfidence string) ([]FindingRow, error) {
	// A snapshot, when present, is this scan's own text for the finding (see migration 14).
	rows, err := s.DB.QueryContext(ctx, `SELECT f.id, a.address, COALESCE(f.port,0), COALESCE(f.proto,''), COALESCE(sn.title,f.title), COALESCE(f.family,''),
		f.severity, f.cvss_score, f.kev, COALESCE(sn.synopsis,f.synopsis,''), COALESCE(sn.description,f.description,''), COALESCE(sn.remediation,f.remediation,''),
		f.confidence, f.detection, f.epss, COALESCE(sn.product,f.product,''), COALESCE(sn.version,f.version,''), COALESCE(f.exploit_sources,''),
		t.status, t.reason, t.created_at, t.expires_at, a.criticality
		FROM finding f JOIN asset a ON a.id=f.asset_id LEFT JOIN triage t ON t.finding_id=f.id
		LEFT JOIN finding_snapshot sn ON sn.finding_id=f.id AND sn.scan_id=?
		WHERE f.id IN (SELECT finding_id FROM finding_occurrence WHERE scan_id=?)`, scanID, scanID)
	if err != nil {
		return nil, err
	}
	var out []FindingRow
	for rows.Next() {
		var r FindingRow
		var cvss, epss sql.NullFloat64
		var kev int
		var exploits string
		var tst, trs, tcr, tex sql.NullString
		if err := rows.Scan(&r.ID, &r.Address, &r.Port, &r.Proto, &r.Title, &r.Family, &r.Severity, &cvss, &kev,
			&r.Synopsis, &r.Description, &r.Remediation, &r.Confidence, &r.Detection, &epss, &r.Product, &r.Version, &exploits,
			&tst, &trs, &tcr, &tex, &r.Criticality); err != nil {
			rows.Close()
			return nil, err
		}
		if tst.Valid {
			r.Triage = &Triage{}
			r.Triage.fill(tst, trs, tcr, tex, time.Now())
		}
		if cvss.Valid {
			v := cvss.Float64
			r.CVSS = &v
		}
		if epss.Valid {
			v := epss.Float64
			r.EPSS = &v
		}
		r.KEV = kev == 1
		if exploits != "" {
			r.Exploits = strings.Split(exploits, ",")
		}
		if minConfidence == "" || model.ConfidenceRank(r.Confidence) >= model.ConfidenceRank(minConfidence) {
			out = append(out, r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// CVEs, engines and evidence are loaded in two batched queries for the whole
	// scan, not one pair per finding (that was 14 s for 13,000 findings).
	idx := make(map[int64]int, len(out))
	for i := range out {
		idx[out[i].ID] = i
	}
	cr, err := s.DB.QueryContext(ctx, `SELECT fc.finding_id, fc.cve_id, COALESCE(c.cwe,'') FROM finding_cve fc
		LEFT JOIN cve c ON c.cve_id=fc.cve_id
		WHERE fc.finding_id IN (SELECT finding_id FROM finding_occurrence WHERE scan_id=?) ORDER BY fc.finding_id, fc.cve_id`, scanID)
	if err != nil {
		return nil, err
	}
	for cr.Next() {
		var fid int64
		var c, cwe string
		if err := cr.Scan(&fid, &c, &cwe); err != nil {
			cr.Close()
			return nil, err
		}
		if i, ok := idx[fid]; ok {
			out[i].CVEs = append(out[i].CVEs, c)
			if cwe != "" && !contains(out[i].CWEs, cwe) {
				out[i].CWEs = append(out[i].CWEs, cwe)
			}
		}
	}
	cr.Close()
	if err := cr.Err(); err != nil {
		return nil, err
	}
	wr, err := s.DB.QueryContext(ctx, `SELECT finding_id, cwe FROM finding_cwe
		WHERE finding_id IN (SELECT finding_id FROM finding_occurrence WHERE scan_id=?) ORDER BY finding_id, cwe`, scanID)
	if err != nil {
		return nil, err
	}
	for wr.Next() {
		var fid int64
		var w string
		if err := wr.Scan(&fid, &w); err != nil {
			wr.Close()
			return nil, err
		}
		if i, ok := idx[fid]; ok && !contains(out[i].CWEs, w) {
			out[i].CWEs = append(out[i].CWEs, w)
		}
	}
	wr.Close()
	if err := wr.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		sort.Strings(out[i].CWEs)
	}
	or, err := s.DB.QueryContext(ctx, `SELECT finding_id, engine, COALESCE(evidence,'') FROM finding_occurrence WHERE scan_id=? ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	seen := map[int64]map[string]bool{}
	ev := map[int64][]string{}
	for or.Next() {
		var fid int64
		var e, evd string
		if err := or.Scan(&fid, &e, &evd); err != nil {
			or.Close()
			return nil, err
		}
		i, ok := idx[fid]
		if !ok {
			continue
		}
		if seen[fid] == nil {
			seen[fid] = map[string]bool{}
		}
		if !seen[fid][e] {
			seen[fid][e] = true
			out[i].Engines = append(out[i].Engines, e)
		}
		if evd != "" {
			ev[fid] = append(ev[fid], evd)
		}
	}
	or.Close()
	if err := or.Err(); err != nil {
		return nil, err
	}
	for fid, list := range ev {
		out[idx[fid]].Evidence = strings.Join(list, "\n")
	}
	sort.SliceStable(out, func(a, b int) bool { return PriorityLess(out[a], out[b]) })
	return out, nil
}

// SetKB records a fact about an asset for later checks (Nessus-style knowledge
// base). Values are stored as JSON.
func (s *Store) SetKB(ctx context.Context, scanID, assetID int64, key string, value any, source string) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return s.W.Do(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO kb(scan_id,asset_id,key,value_json,source) VALUES(?,?,?,?,?)
			ON CONFLICT(scan_id,asset_id,key) DO UPDATE SET value_json=excluded.value_json, source=excluded.source`,
			scanID, assetID, key, string(b), source)
		return err
	})
}

// KB returns all facts for an asset in a scan.
func (s *Store) KB(ctx context.Context, scanID, assetID int64) (map[string]json.RawMessage, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT key,value_json FROM kb WHERE scan_id=? AND asset_id=?`, scanID, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = json.RawMessage(v)
	}
	return out, rows.Err()
}

// RecordCheckRun notes whether a check ran, was skipped, or errored on an asset.
func (s *Store) RecordCheckRun(ctx context.Context, scanID, assetID int64, checkID, state, reason string) error {
	return s.W.Do(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO check_run(scan_id,asset_id,check_id,state,reason) VALUES(?,?,?,?,?)
			ON CONFLICT(scan_id,asset_id,check_id) DO UPDATE SET state=excluded.state, reason=excluded.reason`,
			scanID, assetID, checkID, state, nullable(reason))
		return err
	})
}

// CheckRunCounts returns state -> count for a scan (coverage summary).
func (s *Store) CheckRunCounts(ctx context.Context, scanID int64) (map[string]int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT state,COUNT(*) FROM check_run WHERE scan_id=? GROUP BY state`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// PriorityLess orders findings for display: KEV first, then asset criticality, then confidence,
// public exploit available, CVSS, EPSS; severity, host and title break ties for a stable order.
func PriorityLess(x, y FindingRow) bool {
	if x.KEV != y.KEV {
		return x.KEV
	}
	if x.Criticality != y.Criticality { // a finding on a crown-jewel asset outranks the same finding elsewhere
		return x.Criticality > y.Criticality
	}
	// Severity before confidence, as Nessus orders a report: ranking confidence first put a confirmed INFO above a
	// possible CRITICAL. Uncertain findings carry their "possible" mark, and avoid-false-alarms accuracy hides them.
	if sx, sy := model.SeverityRank(x.Severity), model.SeverityRank(y.Severity); sx != sy {
		return sx > sy
	}
	if cx, cy := model.ConfidenceRank(x.Confidence), model.ConfidenceRank(y.Confidence); cx != cy {
		return cx > cy
	}
	if ex, ey := len(x.Exploits) > 0, len(y.Exploits) > 0; ex != ey {
		return ex
	}
	if vx, vy := deref(x.CVSS), deref(y.CVSS); vx != vy {
		return vx > vy
	}
	if ex, ey := deref(x.EPSS), deref(y.EPSS); ex != ey {
		return ex > ey
	}
	if x.Address != y.Address {
		return x.Address < y.Address
	}
	return x.Title < y.Title
}

func deref(f *float64) float64 {
	if f == nil {
		return 0
	}
	return *f
}

// FindingRef ties a finding in a scan to the engine reference (the check id for
// native checks and audit rules) that produced it.
type FindingRef struct {
	Address, Engine, EngineRef, Title, Severity string
}

// FindingRefs lists every finding occurrence in a scan with its producing check.
func (s *Store) FindingRefs(ctx context.Context, scanID int64) ([]FindingRef, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT a.address, o.engine, o.engine_ref, COALESCE(sn.title,f.title), f.severity
		FROM finding_occurrence o JOIN finding f ON f.id=o.finding_id JOIN asset a ON a.id=f.asset_id
		LEFT JOIN finding_snapshot sn ON sn.finding_id=f.id AND sn.scan_id=o.scan_id
		WHERE o.scan_id=? ORDER BY a.address, 4`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingRef
	for rows.Next() {
		var r FindingRef
		if err := rows.Scan(&r.Address, &r.Engine, &r.EngineRef, &r.Title, &r.Severity); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Occurrence is one engine's sighting of a finding in a scan, with the evidence it recorded.
type Occurrence struct {
	Engine, Ref, Evidence string
}

// FindingOccurrences returns every engine sighting of a finding in one scan, ordered by engine.
func (s *Store) FindingOccurrences(ctx context.Context, scanID, findingID int64) ([]Occurrence, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT engine, COALESCE(engine_ref,''), COALESCE(evidence,'') FROM finding_occurrence
		WHERE scan_id=? AND finding_id=? ORDER BY engine, engine_ref`, scanID, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Occurrence
	for rows.Next() {
		var o Occurrence
		if err := rows.Scan(&o.Engine, &o.Ref, &o.Evidence); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
