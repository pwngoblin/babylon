package native

import (
	"encoding/json"
	"testing"

	"babylon/internal/store"
)

func sshEnv(scripts map[string]string) *Env {
	kb := map[string]json.RawMessage{}
	for id, out := range scripts {
		b, _ := json.Marshal(out)
		kb[store.ScriptKey(22, "tcp", id)] = b
	}
	return &Env{Services: []store.ServiceInfo{{Port: 22, Proto: "tcp", Name: "ssh"}}, KB: kb}
}

func TestSSHKeys(t *testing.T) {
	// Real ssh-hostkey output from the lab (current OpenSSH): nothing to report.
	e := sshEnv(map[string]string{"ssh-hostkey": "\n  3072 bc:0e:83:9d:aa:10:5c:cb:04:a7:c3:05:b8:6e:ef:ab (RSA)\n  256 2f:93:3d:bc:f1:6b:23:a3:db:cc:d0:7b:c3:3c:78:42 (ECDSA)\n  256 ff:50:36:0d:11:d0:96:4d:e4:a9:cd:2d:00:4f:0f:66 (ED25519)"})
	if got := sshKeys.Run(e); len(got) != 0 {
		t.Fatalf("modern keys reported: %+v", got)
	}
	e = sshEnv(map[string]string{
		"ssh-hostkey": "\n  1024 5a:0e:8f:1c:34:9e:07:b1:aa:9d:51:f7:25:20:3a:9b (DSA)\n  1024 0c:3b:5e:7a:11:d9:44:2f:e1:3a:bc:91:6f:44:21:08 (RSA)\n  256 aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99 (ECDSA)",
		"sshv1":       "Server supports SSHv1",
	})
	got := sshKeys.Run(e)
	byKey := map[string]Finding{}
	for _, f := range got {
		byKey[f.Key] = f
	}
	if len(got) != 2 || byKey["sshv1"].Severity != "medium" || byKey["short-hostkey"].Port != 22 {
		t.Fatalf("got %+v", got)
	}
	if ev := byKey["short-hostkey"].Evidence; ev != "host key: 1024-bit DSA (5a:0e:8f:1c:34:9e:07:b1:aa:9d:51:f7:25:20:3a:9b)\nhost key: 1024-bit RSA (0c:3b:5e:7a:11:d9:44:2f:e1:3a:bc:91:6f:44:21:08)" {
		t.Fatalf("evidence %q", ev)
	}
	if why := sshKeys.Needs(&Env{}); why == "" {
		t.Fatal("no SSH data must skip")
	}
}
