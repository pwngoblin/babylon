package dbaudit

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

// MongoDB is the engine name of MongoDB servers.
const MongoDB = "mongodb"

// mongoCommands are the only commands the MongoDB collector runs, all against the admin database and all read-only:
// they report the build, the server's parsed configuration and the user list (without credentials). readOnly refuses
// any other command before it reaches the server, and a test asserts that nothing else is sent.
var mongoCommands = []string{"buildInfo", "getCmdLineOpts", "usersInfo"}

// MongoCommands lists the commands the MongoDB collector can run.
func MongoCommands() []string { return append([]string(nil), mongoCommands...) }

// mongoRunner runs one admin command; the real one wraps the driver, tests use canned replies.
type mongoRunner func(ctx context.Context, cmd bson.D) (bson.M, error)

// readOnly wraps a runner so that only the allowlisted commands reach the server, and usersInfo never asks for
// password hashes.
func readOnly(run mongoRunner) mongoRunner {
	return func(ctx context.Context, cmd bson.D) (bson.M, error) {
		if len(cmd) == 0 || !slices.Contains(mongoCommands, cmd[0].Key) {
			return nil, fmt.Errorf("refusing MongoDB command %v: not on the read-only list", cmd)
		}
		for _, e := range cmd[1:] {
			if e.Key == "showCredentials" || e.Key == "showPrivileges" || e.Key == "showAuthenticationRestrictions" {
				return nil, fmt.Errorf("refusing MongoDB option %s", e.Key)
			}
		}
		return run(ctx, cmd)
	}
}

func collectMongo(ctx context.Context, host string, port int, c Creds) (*Facts, error) {
	connect := func(useTLS bool) (*mongo.Client, error) {
		o := options.Client().
			SetHosts([]string{net.JoinHostPort(host, strconv.Itoa(port))}).
			SetDirect(true).
			SetAppName("babylon-audit").
			SetConnectTimeout(10 * time.Second).
			SetServerSelectionTimeout(10 * time.Second).
			SetReadPreference(readpref.Primary())
		if c.User != "" {
			o.SetAuth(options.Credential{Username: c.User, Password: c.Password, AuthSource: "admin"})
		}
		if useTLS {
			// Like PostgreSQL's sslmode=require: encrypt, without judging the certificate (the TLS stage audits it).
			o.SetTLSConfig(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // audit connection, cert checked elsewhere
		}
		cl, err := mongo.Connect(o)
		if err != nil {
			return nil, err
		}
		if err := cl.Ping(ctx, readpref.Primary()); err != nil {
			_ = cl.Disconnect(context.WithoutCancel(ctx))
			return nil, err
		}
		return cl, nil
	}
	// Ask the port for a TLS handshake first: the driver only reports a server without TLS after its whole
	// server-selection timeout, and its error text is not a stable signal.
	encrypted, err := speaksTLS(ctx, net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	if !encrypted && !c.AllowPlaintext && c.User != "" {
		return nil, errors.New(plaintextHint)
	}
	cl, err := connect(encrypted)
	if err != nil {
		return nil, err
	}
	defer cl.Disconnect(context.WithoutCancel(ctx))
	admin := cl.Database("admin")
	run := func(ctx context.Context, cmd bson.D) (bson.M, error) {
		var m bson.M
		err := admin.RunCommand(ctx, cmd).Decode(&m)
		return m, err
	}
	f, err := mongoFacts(ctx, run)
	if f != nil {
		f.Encrypted = encrypted
	}
	return f, err
}

// speaksTLS reports whether the server completes a TLS handshake on addr. A server that answers the ClientHello
// by closing the connection or with something that is not TLS does not speak it; a failure to connect, or no
// answer within the timeout, is an error rather than a verdict.
func speaksTLS(ctx context.Context, addr string) (bool, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // probe only: is TLS offered at all
	err = conn.HandshakeContext(ctx)
	if err == nil {
		return true, nil
	}
	var ne net.Error
	if (errors.As(err, &ne) && ne.Timeout()) || ctx.Err() != nil {
		return false, fmt.Errorf("TLS probe of %s: no answer: %w", addr, err)
	}
	return false, nil
}

// mongoFacts turns the three command replies into Facts. Only buildInfo is required: the other two need privileges
// (clusterMonitor, viewUser) the audit account may lack, and their rules then report unknown.
func mongoFacts(ctx context.Context, run mongoRunner) (*Facts, error) {
	run = readOnly(run)
	f := &Facts{Engine: MongoDB, Settings: map[string]string{}}
	bi, err := run(ctx, bson.D{{Key: "buildInfo", Value: 1}})
	if err != nil {
		return nil, fmt.Errorf("reading the server version: %w", err)
	}
	f.Version, _ = bi["version"].(string)
	if opts, err := run(ctx, bson.D{{Key: "getCmdLineOpts", Value: 1}}); err != nil {
		f.Errors = append(f.Errors, "settings: "+err.Error())
	} else if parsed, ok := asMap(opts["parsed"]); ok {
		flatten("", parsed, f.Settings)
	}
	if ui, err := run(ctx, bson.D{{Key: "usersInfo", Value: bson.D{{Key: "forAllDBs", Value: true}}}}); err != nil {
		f.Errors = append(f.Errors, "users: "+err.Error())
	} else {
		users, _ := ui["users"].(bson.A)
		for _, u := range users {
			um, ok := asMap(u)
			if !ok {
				continue
			}
			name, _ := um["user"].(string)
			db, _ := um["db"].(string)
			a := Account{Name: name + "@" + db, CanLogin: true}
			if rs, ok := um["roles"].(bson.A); ok {
				var roles []string
				for _, r := range rs {
					rm, ok := asMap(r)
					if !ok {
						continue
					}
					role, _ := rm["role"].(string)
					rdb, _ := rm["db"].(string)
					roles = append(roles, role+"@"+rdb)
					if rdb == "admin" && mongoSuperRoles[role] {
						a.Super = true
					}
				}
				sort.Strings(roles)
				a.Description = strings.Join(roles, ",")
			}
			f.Accounts = append(f.Accounts, a)
		}
	}
	return f, nil
}

// Built-in roles that amount to full control of the server: root directly, or the ability to grant itself anything.
var mongoSuperRoles = map[string]bool{"root": true, "__system": true, "userAdminAnyDatabase": true, "dbOwner": true, "userAdmin": true}

func asMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case bson.M:
		return m, true
	case map[string]any:
		return m, true
	case bson.D:
		out := map[string]any{}
		for _, e := range m {
			out[e.Key] = e.Value
		}
		return out, true
	}
	return nil, false
}

// flatten writes a nested configuration as lower-case dotted keys: net.bindipall=true, security.authorization=enabled.
func flatten(prefix string, m map[string]any, out map[string]string) {
	for k, v := range m {
		key := strings.ToLower(k)
		if prefix != "" {
			key = prefix + "." + key
		}
		if sub, ok := asMap(v); ok {
			flatten(key, sub, out)
			continue
		}
		if a, ok := v.(bson.A); ok {
			parts := make([]string, 0, len(a))
			for _, x := range a {
				parts = append(parts, fmt.Sprint(x))
			}
			out[key] = strings.Join(parts, ",")
			continue
		}
		out[key] = fmt.Sprint(v)
	}
}
