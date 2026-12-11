package dbaudit

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"babylon/internal/verdict"
)

// fakeMongo answers the collector's commands with canned replies (nested documents as bson.D, the way the driver
// decodes them) and records every command it receives.
type fakeMongo struct {
	replies map[string]bson.M
	errs    map[string]error
	sent    []bson.D
}

func (m *fakeMongo) run(_ context.Context, cmd bson.D) (bson.M, error) {
	m.sent = append(m.sent, cmd)
	if err := m.errs[cmd[0].Key]; err != nil {
		return nil, err
	}
	if r, ok := m.replies[cmd[0].Key]; ok {
		return r, nil
	}
	return nil, errors.New("no such command")
}

func labMongo() *fakeMongo {
	return &fakeMongo{replies: map[string]bson.M{
		"buildInfo": {"version": "8.0.4", "ok": 1.0},
		"getCmdLineOpts": {"ok": 1.0, "parsed": bson.D{
			{Key: "net", Value: bson.D{{Key: "bindIp", Value: "127.0.0.1,10.0.0.5"}, {Key: "port", Value: int32(27017)},
				{Key: "tls", Value: bson.D{{Key: "mode", Value: "requireTLS"}}}}},
			{Key: "security", Value: bson.D{{Key: "authorization", Value: "enabled"}, {Key: "javascriptEnabled", Value: false}}},
		}},
		"usersInfo": {"ok": 1.0, "users": bson.A{
			bson.D{{Key: "user", Value: "admin"}, {Key: "db", Value: "admin"}, {Key: "roles", Value: bson.A{
				bson.D{{Key: "role", Value: "root"}, {Key: "db", Value: "admin"}}}}},
			bson.D{{Key: "user", Value: "app"}, {Key: "db", Value: "shop"}, {Key: "roles", Value: bson.A{
				bson.D{{Key: "role", Value: "readWrite"}, {Key: "db", Value: "shop"}},
				bson.D{{Key: "role", Value: "dbOwner"}, {Key: "db", Value: "shop"}}}}}, // dbOwner of its own database only
		}},
	}}
}

func TestMongoCollectorSendsOnlyReadOnlyCommands(t *testing.T) {
	m := labMongo()
	if _, err := mongoFacts(context.Background(), m.run); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, c := range m.sent {
		keys = append(keys, c[0].Key)
		for _, e := range c[1:] {
			if strings.HasPrefix(e.Key, "show") {
				t.Errorf("%s sent with %s", c[0].Key, e.Key)
			}
		}
	}
	if !slices.Equal(keys, MongoCommands()) {
		t.Errorf("sent %v, want exactly %v", keys, MongoCommands())
	}
	for _, c := range MongoCommands() {
		switch c {
		case "buildInfo", "getCmdLineOpts", "usersInfo": // read-only by MongoDB's own documentation
		default:
			t.Errorf("unreviewed command on the allowlist: %s", c)
		}
	}
}

func TestMongoGuardRefusesEverythingElse(t *testing.T) {
	reached := false
	run := readOnly(func(context.Context, bson.D) (bson.M, error) { reached = true; return bson.M{}, nil })
	for _, cmd := range []bson.D{
		{{Key: "dropDatabase", Value: 1}},
		{{Key: "shutdown", Value: 1}},
		{{Key: "setParameter", Value: 1}, {Key: "javascriptEnabled", Value: false}},
		{{Key: "createUser", Value: "x"}},
		{{Key: "eval", Value: "1"}},
		{{Key: "usersInfo", Value: 1}, {Key: "showCredentials", Value: true}},
		{{Key: "usersInfo", Value: 1}, {Key: "showPrivileges", Value: true}},
		{},
	} {
		if _, err := run(context.Background(), cmd); err == nil {
			t.Errorf("%v was not refused", cmd)
		}
	}
	if reached {
		t.Fatal("a refused command reached the server")
	}
}

func TestMongoFactsParsing(t *testing.T) {
	f, err := mongoFacts(context.Background(), labMongo().run)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"net.bindip": "127.0.0.1,10.0.0.5", "net.port": "27017", "net.tls.mode": "requireTLS",
		"security.authorization": "enabled", "security.javascriptenabled": "false"}
	for k, v := range want {
		if got, _ := f.Setting(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if f.Version != "8.0.4" || len(f.Accounts) != 2 || len(f.Errors) != 0 {
		t.Fatalf("facts: %+v", f)
	}
	if !f.Accounts[0].Super || f.Accounts[0].Name != "admin@admin" {
		t.Errorf("root on admin must be super: %+v", f.Accounts[0])
	}
	if f.Accounts[1].Super || f.Accounts[1].Description != "dbOwner@shop,readWrite@shop" {
		t.Errorf("dbOwner of an ordinary database is not super: %+v", f.Accounts[1])
	}
}

func TestMongoMissingPrivilegesAreRecorded(t *testing.T) {
	m := labMongo()
	m.errs = map[string]error{"getCmdLineOpts": errors.New("not authorized on admin"), "usersInfo": errors.New("not authorized on admin")}
	f, err := mongoFacts(context.Background(), m.run)
	if err != nil {
		t.Fatal(err)
	}
	r := results(f)
	for _, id := range []string{"MG-001", "MG-003", "MG-004", "MG-005"} {
		if r[id].Status != verdict.Unknown {
			t.Errorf("%s with unreadable facts: %+v", id, r[id])
		}
	}
	m.errs = map[string]error{"buildInfo": errors.New("connection reset")}
	if _, err := mongoFacts(context.Background(), m.run); err == nil {
		t.Error("a failed buildInfo must fail the collection")
	}
}

func TestMongoRules(t *testing.T) {
	secure, err := mongoFacts(context.Background(), labMongo().run)
	if err != nil {
		t.Fatal(err)
	}
	for id, res := range results(secure) {
		if res.Status != verdict.Pass {
			t.Errorf("hardened server: %s %+v", id, res)
		}
	}

	open := &Facts{Engine: MongoDB, Settings: map[string]string{"net.bindipall": "true", "net.port": "27017"},
		Accounts: []Account{{Name: "admin@admin", Super: true}, {Name: "ops@admin", Super: true}}}
	r := results(open)
	for _, id := range []string{"MG-001", "MG-002", "MG-003", "MG-004", "MG-005"} {
		if r[id].Status != verdict.Fail {
			t.Errorf("default-configured server: %s %+v", id, r[id])
		}
	}
	if !strings.Contains(r["MG-001"].Evidence, "default: disabled") || !strings.Contains(r["MG-005"].Evidence, "default: true") {
		t.Errorf("evidence should name the default: %q %q", r["MG-001"].Evidence, r["MG-005"].Evidence)
	}

	cases := []struct {
		id       string
		settings map[string]string
		enc      bool
		want     verdict.Status
	}{
		{"MG-001", map[string]string{"security.keyfile": "/etc/mongo.key"}, false, verdict.Pass},
		{"MG-001", map[string]string{"security.clusterauthmode": "x509"}, false, verdict.Pass},
		{"MG-001", map[string]string{"security.authorization": "disabled"}, false, verdict.Fail},
		{"MG-002", map[string]string{"net.port": "1"}, true, verdict.Pass}, // the audit connection used TLS
		{"MG-002", map[string]string{"net.tls.mode": "disabled"}, false, verdict.Fail},
		{"MG-002", map[string]string{"net.ssl.mode": "requireSSL"}, false, verdict.Pass},
		{"MG-002", map[string]string{}, true, verdict.Pass},
		{"MG-002", map[string]string{}, false, verdict.Unknown},
		{"MG-003", map[string]string{"net.bindip": "0.0.0.0"}, false, verdict.Fail},
		{"MG-003", map[string]string{"net.bindip": "127.0.0.1, ::"}, false, verdict.Fail},
		{"MG-003", map[string]string{"net.port": "27017"}, false, verdict.Pass}, // default: localhost only
		{"MG-005", map[string]string{"security.javascriptenabled": "true"}, false, verdict.Fail},
	}
	for _, c := range cases {
		f := &Facts{Engine: MongoDB, Settings: c.settings, Encrypted: c.enc}
		var rule Rule
		for _, r := range RulesFor(MongoDB) {
			if r.ID == c.id {
				rule = r
			}
		}
		if got := rule.Eval(f).Status; got != c.want {
			t.Errorf("%s %v tls=%v: %s, want %s", c.id, c.settings, c.enc, got, c.want)
		}
	}
}

func TestSpeaksTLS(t *testing.T) {
	ctx := context.Background()
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsSrv.Close()
	if ok, err := speaksTLS(ctx, tlsSrv.Listener.Addr().String()); !ok || err != nil {
		t.Errorf("TLS server: %v %v", ok, err)
	}

	// A plaintext server that reads the ClientHello and hangs up, as mongod without TLS does.
	plain := listen(t, func(c net.Conn) { _, _ = c.Read(make([]byte, 512)); c.Close() })
	if ok, err := speaksTLS(ctx, plain); ok || err != nil {
		t.Errorf("plaintext server: %v %v", ok, err)
	}
	// One that answers with something that is not TLS.
	garbage := listen(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 512))
		_, _ = c.Write([]byte("HTTP/1.0 400 Bad\r\n\r\n"))
		c.Close()
	})
	if ok, err := speaksTLS(ctx, garbage); ok || err != nil {
		t.Errorf("non-TLS reply: %v %v", ok, err)
	}
	// Silence is not a verdict.
	silent := listen(t, func(c net.Conn) { time.Sleep(2 * time.Second); c.Close() })
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, err := speaksTLS(short, silent); err == nil {
		t.Error("a server that never answers must be an error, not 'no TLS'")
	}
	if _, err := speaksTLS(ctx, "127.0.0.1:1"); err == nil {
		t.Error("a closed port must be an error")
	}
}

func listen(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return l.Addr().String()
}
