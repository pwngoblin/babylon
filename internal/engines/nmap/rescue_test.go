package nmap

import (
	"strings"
	"testing"

	"babylon/internal/model"
	"babylon/internal/policy"
)

func TestPlanRescueOnlyAsksForMissingScriptsOnOpenTCPPorts(t *testing.T) {
	h := model.Host{Address: "10.0.0.5", Ports: []model.Port{
		{Number: 16379, Proto: "tcp", State: "open", Service: model.Service{Name: "redis"}},                                                                   // redis-info missing
		{Number: 11211, Proto: "tcp", State: "open", Service: model.Service{Name: "memcached"}, Scripts: []model.Script{{ID: "memcached-info", Output: "x"}}}, // present
		{Number: 445, Proto: "tcp", State: "open", Service: model.Service{Name: "microsoft-ds"}, Scripts: []model.Script{{ID: "smb2-security-mode", Output: "signing"}}},
		{Number: 3306, Proto: "tcp", State: "open", Service: model.Service{Name: "mysql"}, Scripts: []model.Script{{ID: "mysql-info", Output: "  "}}}, // empty output counts as missing
		{Number: 80, Proto: "tcp", State: "open", Service: model.Service{Name: "http"}},                                                               // no rescue script for http
		{Number: 27017, Proto: "tcp", State: "closed", Service: model.Service{Name: "mongodb"}},                                                       // not open
		{Number: 161, Proto: "udp", State: "open", Service: model.Service{Name: "snmp"}},
	}}
	plan := PlanRescue(h)
	if got := strings.Join(plan.Scripts(), ","); got != "mysql-info,redis-info,smb-os-discovery,smb-protocols" {
		t.Fatalf("scripts = %s (plan %v)", got, plan)
	}
	if len(plan) != 3 || len(plan[445]) != 2 || plan[445][0] != "smb-protocols" || plan[445][1] != "smb-os-discovery" {
		t.Fatalf("plan: %v", plan)
	}
	if !PlanRescue(model.Host{}).Empty() {
		t.Error("a host with nothing missing must have an empty plan")
	}
}

func TestEveryRescueScriptIsCuratedAndSafe(t *testing.T) {
	for svc, scripts := range rescueByService {
		for _, s := range scripts {
			if policy.NamedNSEReason(s) == "" {
				t.Errorf("rescue script %s (service %s) is not on the curated allowlist", s, svc)
			}
		}
	}
}

func TestRescueArgsAreBoundedAndRefuseUnknownThings(t *testing.T) {
	args, err := RescueArgs("127.0.0.1", RescuePlan{16379: {"redis-info"}, 11211: {"memcached-info"}}, "/tmp/r.xml", Opts{Timing: policy.Timing{ScriptTimeout: "15s"}})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"-p 11211,16379", "--script memcached-info,redis-info", "--script-timeout 15s", "-sV", "-oX /tmp/r.xml"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
	if args[len(args)-1] != "127.0.0.1" {
		t.Errorf("target must be last: %v", args)
	}
	if _, err := RescueArgs("127.0.0.1", RescuePlan{80: {"http-vuln-cve2017-5638"}}, "x", Opts{}); err == nil {
		t.Error("a script outside the allowlist was accepted")
	}
	if _, err := RescueArgs("-oN /etc/passwd", RescuePlan{80: {"redis-info"}}, "x", Opts{}); err == nil {
		t.Error("an option-like target was accepted")
	}
	if _, err := RescueArgs("127.0.0.1", RescuePlan{}, "x", Opts{}); err == nil {
		t.Error("an empty plan was accepted")
	}
	if _, err := RescueArgs("127.0.0.1", RescuePlan{70000: {"redis-info"}}, "x", Opts{}); err == nil {
		t.Error("an out-of-range port was accepted")
	}
}

func TestPlanIdentifyAndArgs(t *testing.T) {
	h := model.Host{Address: "10.0.0.5", Ports: []model.Port{
		{Number: 15432, Proto: "tcp", State: "open"},
		{Number: 9999, Proto: "tcp", State: "open", Service: model.Service{Name: "unknown"}},
		{Number: 514, Proto: "tcp", State: "open", Service: model.Service{Name: "tcpwrapped"}},
		{Number: 22, Proto: "tcp", State: "open", Service: model.Service{Name: "ssh"}},
		{Number: 161, Proto: "udp", State: "open"},
	}}
	got := PlanIdentify(h)
	if len(got) != 2 || got[0] != 9999 || got[1] != 15432 {
		t.Fatalf("plan=%v", got)
	}
	args, err := IdentifyArgs("10.0.0.5", got, "/tmp/x.xml", Opts{})
	if err != nil {
		t.Fatal(err)
	}
	j := strings.Join(args, " ")
	if !strings.Contains(j, "-p 9999,15432 -sV -n") || strings.Contains(j, "--script") {
		t.Errorf("args=%s", j)
	}
	if _, err := IdentifyArgs("10.0.0.5;id", got, "/tmp/x.xml", Opts{}); err == nil {
		t.Error("a bad target must be refused")
	}
}
