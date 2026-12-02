package store

import "context"

// CheckProof says how often a check has actually run, and produced a finding, across stored scans.
type CheckProof struct {
	Ran  int // scans in which the check ran
	Hits int // scans in which it reported a finding
}

// CheckProofForScans aggregates check_run and finding_occurrence over the completed (or partial) scans whose name starts
// with namePrefix (the lab gate and `babylon lab run` name their scans "lab"). It returns per-check counts and the number
// of scans considered. A check that only ever ran and found nothing has been shown to stay quiet, not to detect.
func (s *Store) CheckProofForScans(ctx context.Context, namePrefix string) (map[string]CheckProof, int, error) {
	const scans = `SELECT id FROM scan WHERE name LIKE ? ESCAPE '\' AND status IN ('completed','partial')`
	like := escapeLikePrefix(namePrefix) + "%"
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM (`+scans+`)`, like).Scan(&n); err != nil {
		return nil, 0, err
	}
	out := map[string]CheckProof{}
	rows, err := s.DB.QueryContext(ctx, `SELECT check_id, COUNT(DISTINCT scan_id) FROM check_run WHERE state='ran' AND scan_id IN (`+scans+`) GROUP BY check_id`, like)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var id string
		var c int
		if err := rows.Scan(&id, &c); err != nil {
			rows.Close()
			return nil, 0, err
		}
		out[id] = CheckProof{Ran: c}
	}
	rows.Close()
	hrows, err := s.DB.QueryContext(ctx, `SELECT engine_ref, COUNT(DISTINCT scan_id) FROM finding_occurrence WHERE engine='native' AND scan_id IN (`+scans+`) GROUP BY engine_ref`, like)
	if err != nil {
		return nil, 0, err
	}
	defer hrows.Close()
	for hrows.Next() {
		var id string
		var c int
		if err := hrows.Scan(&id, &c); err != nil {
			return nil, 0, err
		}
		p := out[id]
		p.Hits = c
		out[id] = p
	}
	return out, n, hrows.Err()
}

func escapeLikePrefix(s string) string {
	r := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' || s[i] == '%' || s[i] == '_' {
			r = append(r, '\\')
		}
		r = append(r, s[i])
	}
	return string(r)
}
