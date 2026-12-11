package pack

import (
	"strings"
	"testing"

	"babylon/internal/native"
	"babylon/internal/store"
)

func unlessDef(t *testing.T) Def {
	t.Helper()
	d := Def{ID: "BBL-T-0001", Name: "n", Family: "f", Severity: "low", Kind: "probe", Transport: "http",
		When:    When{Ports: []int{80, 8080}, Unless: []Cond{{Field: "product", Regex: "(?i)tomcat"}}},
		Steps:   []Step{{HTTP: &HTTPStep{Method: "OPTIONS", Path: "/"}, Expect: Expect{Header: map[string]string{"Allow": "PUT"}}}},
		Finding: FindingDef{Title: "t", Synopsis: "s", Description: "d", Remediation: "r"},
		Tests:   []Test{{Name: "a", Want: "finding", Responses: []Response{{Status: 200}}}, {Name: "b", Want: "none", Responses: []Response{{Status: 200}}}}}
	if err := d.validate(); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestWhenUnlessExcludesTheServiceAndSaysWhy(t *testing.T) {
	d := unlessDef(t)
	tomcat := store.ServiceInfo{Port: 8080, Proto: "tcp", Name: "http", Product: "Apache Tomcat"}
	nginx := store.ServiceInfo{Port: 80, Proto: "tcp", Name: "http", Product: "nginx"}
	chk := Compile(d)
	if why := chk.Needs(&native.Env{Services: []store.ServiceInfo{tomcat}}); !strings.Contains(why, "when.unless") {
		t.Fatalf("a host with only Tomcat in scope must be skipped with the reason, got %q", why)
	}
	got := d.services(&native.Env{Services: []store.ServiceInfo{tomcat, nginx}})
	if len(got) != 1 || got[0].Port != 80 {
		t.Fatalf("the other web server must still be judged: %+v", got)
	}
	if why := chk.Needs(&native.Env{Services: []store.ServiceInfo{{Port: 22, Proto: "tcp", Name: "ssh"}}}); !strings.HasPrefix(why, "no open service") {
		t.Fatalf("out of scope keeps its own reason: %q", why)
	}
}

func TestWhenUnlessIsValidated(t *testing.T) {
	for _, c := range []Cond{{Field: "body", Regex: "x"}, {Field: "product", Regex: "("}, {Field: "product", Regex: "x", Not: true}} {
		d := unlessDef(t)
		d.When.Unless = []Cond{c}
		if err := d.validate(); err == nil || !strings.Contains(err.Error(), "when.unless") {
			t.Errorf("%+v accepted: %v", c, err)
		}
	}
}
