package native

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestJQueryVersionFromPage(t *testing.T) {
	cases := []struct{ body, want string }{
		{`<script src="/js/jquery-1.12.4.min.js"></script>`, "1.12.4"},
		{`<script src="js/jquery-3.4.1.slim.min.js"></script>`, "3.4.1"},
		{`<script src='jquery.1.8.3.min.js'></script>`, "1.8.3"},
		{`<script src="https://ajax.googleapis.com/ajax/libs/jquery/1.12.4/jquery.min.js"></script>`, "1.12.4"},
		{`<script src="https://cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js"></script>`, "3.4.1"},
		{`<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1" id="jquery-core-js"></script>`, "3.7.1"},
		{"<script>/*! jQuery v2.2.4 | (c) jQuery Foundation | jquery.org/license */</script>", "2.2.4"},
		// Plugins and companions carry their own versions: never read as jQuery's.
		{`<script src="/js/jquery-ui-1.12.1.min.js"></script><script src="/js/jquery-migrate-1.4.1.js"></script>`, ""},
		{`<script src="/js/jquery.validate-1.19.0.js"></script>`, ""},
		{`<script src="/wp-content/plugins/x/script.js?ver=1.2.3"></script>`, ""},
		{`<p>no scripts</p>`, ""},
	}
	for _, c := range cases {
		if got, _ := jqueryVersion(c.body); got != c.want {
			t.Errorf("%s: got %q, want %q", c.body, got, c.want)
		}
	}
}

func TestJQueryAdvisories(t *testing.T) {
	cases := []struct {
		version, title string
		cves           []string
	}{
		{"1.12.4", "jQuery 1.12.4 < 3.5.0", []string{"CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11022", "CVE-2020-11023"}},
		{"1.4.2", "jQuery 1.4.2 < 3.5.0", []string{"CVE-2011-4969", "CVE-2012-6708", "CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11022", "CVE-2020-11023"}},
		{"3.4.1", "jQuery 3.4.1 < 3.5.0", []string{"CVE-2020-11022", "CVE-2020-11023"}},
		{"1.1", "jQuery 1.1 < 3.5.0", []string{"CVE-2011-4969", "CVE-2012-6708", "CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11023"}}, // before 1.2: not CVE-2020-11022
		{"3.5.0", "", nil},
		{"3.7.1", "", nil},
	}
	for _, c := range cases {
		f := jqueryFinding(80, c.version, "test")
		if c.title == "" {
			if f != nil {
				t.Errorf("%s: unexpected %+v", c.version, f)
			}
			continue
		}
		if f == nil || !strings.HasPrefix(f.Title, c.title) || strings.Join(f.CVEs, ",") != strings.Join(c.cves, ",") || f.Detection != "version" {
			t.Errorf("%s: got %+v", c.version, f)
		}
	}
}

func TestHTTPPageReadsJQuery(t *testing.T) {
	// Versioned reference: no extra request.
	var hits atomic.Int32
	e := pageEnv(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Write([]byte(`<html><script src="/static/jquery-1.12.4.min.js"></script></html>`))
	})
	got := httpPage.Run(e)
	if len(got) != 1 || got[0].Key != "jquery" || !strings.Contains(got[0].Evidence, "jquery-1.12.4.min.js") || hits.Load() != 1 {
		t.Fatalf("got %+v after %d requests", got, hits.Load())
	}

	// Unversioned same-service file: one GET of it, version from its banner.
	var paths []string
	e = pageEnv(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/assets/jquery.min.js" {
			w.Write([]byte("/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */\n!function(e,t){}"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Write([]byte(`<html><script src="assets/jquery.min.js"></script></html>`))
	})
	got = httpPage.Run(e)
	if len(got) != 1 || !strings.HasPrefix(got[0].Title, "jQuery 3.4.1 < 3.5.0") || strings.Join(paths, ",") != "/,/assets/jquery.min.js" {
		t.Fatalf("got %+v, requests %v", got, paths)
	}
}

func TestJQueryFileStaysOnTheService(t *testing.T) {
	page := "http://10.0.0.5:8080/app/"
	if u := jqueryFile(page, `<script src="https://code.jquery.com/jquery.min.js"></script>`); u != "" {
		t.Errorf("CDN file would be fetched: %s", u)
	}
	if u := jqueryFile(page, `<script src="//10.0.0.5:9090/jquery.js"></script>`); u != "" {
		t.Errorf("another port would be fetched: %s", u)
	}
	if u := jqueryFile(page, `<script src="js/jquery.js"></script>`); u != "http://10.0.0.5:8080/app/js/jquery.js" {
		t.Errorf("relative file: %s", u)
	}
}
