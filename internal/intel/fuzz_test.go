package intel

import (
	"bytes"
	"testing"
)

// Feed files are downloaded from the internet; a truncated, corrupted or hostile file must never crash an update
// (and with it the scan that depends on it).
func FuzzFeedParsers(f *testing.F) {
	f.Add([]byte(`{"catalogVersion":"1","vulnerabilities":[{"cveID":"CVE-2021-1","dateAdded":"2021-01-01","knownRansomwareCampaignUse":"Known"}]}`))
	f.Add([]byte("#model_version:v1,score_date:2026-01-01T00:00:00Z\ncve,epss,percentile\nCVE-2021-1,0.5,0.9\n"))
	f.Add([]byte(`{"resultsPerPage":1,"totalResults":1,"timestamp":"2026-01-01T00:00:00.000","vulnerabilities":[{"cve":{"id":"CVE-2021-1","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*","versionEndExcluding":"2"}]}]}]}}]}`))
	f.Add([]byte(`{"id":"USN-1","modified":"2026-01-01T00:00:00Z","aliases":["CVE-2021-1"],"affected":[{"package":{"ecosystem":"Ubuntu:20.04:LTS","name":"x"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1"}]}]}]}`))
	f.Add([]byte(`{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-1"},"containers":{"cna":{"affected":[{"vendor":"v","product":"p","versions":[{"version":"1","lessThan":"2","status":"affected"}]}]}}}`))
	f.Add([]byte("id,file,description,date_published,author,type,platform,port,codes\n1,a,b,2020-01-01,c,remote,php,80,CVE-2020-1\n"))
	f.Add([]byte(`{"a":{"cve":["CVE-2020-1"],"name":"n","type":"exploit"}}`))
	f.Add([]byte(`{"Vulnerability":[{"CVE":"CVE-2026-1","FixedBuild":"10.0.1.1"}]}`))
	f.Add([]byte(`<html><a href="/en-us/100100">macOS Sequoia 15.1</a>CVE-2024-1234</html>`))
	f.Add([]byte("cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*"))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseKEV(bytes.NewReader(b))
		ParseEPSS(bytes.NewReader(b))
		ParseNVDPage(bytes.NewReader(b))
		ParseOSV(b)
		ParseCVE5(b)
		ParseExploitDB(bytes.NewReader(b))
		ParseMetasploit(bytes.NewReader(b))
		ParseMSRC(bytes.NewReader(b))
		ParseAppleIndex(bytes.NewReader(b))
		ParseAppleArticle(bytes.NewReader(b))
		ParseCPE(string(b))
	})
}
