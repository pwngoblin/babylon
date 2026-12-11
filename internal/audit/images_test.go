package audit

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestImageCommandsAreReadOnlyAndClosed(t *testing.T) {
	if !allowed[cmdDockerImages] {
		t.Fatal("image listing must be in the allowlist")
	}
	for _, bad := range []string{" rm", " rmi", " run ", " exec ", " create ", " cp ", " pull ", " load", " import", " tag ", " prune", " build ", ";", "`", "$(", ">"} {
		if strings.Contains(strings.ReplaceAll(cmdDockerImages, "2>/dev/null", ""), bad) {
			t.Errorf("image listing contains %q", bad)
		}
	}
	fields := strings.Fields(cmdDockerImages)
	for i, w := range fields {
		if w == "docker" && !(fields[i+1] == "image" && (fields[i+2] == "ls" || fields[i+2] == "inspect")) {
			t.Errorf("docker used with %v", fields[i:i+3])
		}
	}
	id := "sha256:" + strings.Repeat("ab", 32)
	if c, ok := ImageSaveCommand(id); !ok || c != "docker image save "+id || !IsImageSave(c) {
		t.Fatalf("save command for %s: %q %v", id, c, ok)
	}
	// Nothing but a full lower-case digest is accepted: no tags, no shell text, no second argument.
	for _, bad := range []string{"nginx:latest", id + " -o /etc/passwd", id + ";id", id + "\n", "sha256:" + strings.Repeat("AB", 32), "sha256:abc", "$(id)", id + " " + id} {
		if _, ok := ImageSaveCommand(bad); ok {
			t.Errorf("save command built for %q", bad)
		}
		if IsImageSave("docker image save " + bad) {
			t.Errorf("IsImageSave accepted %q", bad)
		}
	}
	if allowed["docker image save "+id] || sudoAllowed["docker image save "+id] {
		t.Error("image save must not be runnable through Run, only Stream")
	}
	// Streamers refuse anything else, before running anything.
	for _, cmd := range []string{"cat /etc/shadow", cmdDockerImages, "docker image rm " + id} {
		if err := (LocalRunner{}).Stream(context.Background(), cmd, 1, time.Second, func(io.Reader) error { return nil }); !errors.Is(err, ErrCommandNotAllowed) && !errors.Is(err, ErrLocalUnsupported) {
			t.Errorf("local stream of %q: %v", cmd, err)
		}
		var s Session // no client: refusing must happen before any use of it
		if err := s.Stream(context.Background(), cmd, 1, time.Second, func(io.Reader) error { return nil }); !errors.Is(err, ErrCommandNotAllowed) {
			t.Errorf("ssh stream of %q: %v", cmd, err)
		}
	}
}

func TestParseImages(t *testing.T) {
	a, b := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	out := a + "|nginx:1.25,web:prod|187000000|linux\n" + b + "||5000|linux\n" + a + "|nginx:1.25|1|linux\nnot-an-id|x|1|linux\n"
	got := ParseImages(out)
	if len(got) != 2 || got[0].Name() != "bbbbbbbbbbbb" || got[1].Name() != "nginx:1.25" || got[1].Size != 187000000 || len(got[1].Tags) != 2 {
		t.Fatalf("%+v", got)
	}
}

type tarEntry struct {
	name, body, link string
}

func mkTar(t *testing.T, es []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		if e.link != "" {
			h = &tar.Header{Name: e.name, Linkname: e.link, Typeflag: tar.TypeSymlink}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		io.WriteString(tw, e.body)
	}
	tw.Close()
	return buf.Bytes()
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

const dpkgBase = `Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl (3.0.11-1~deb12u1)
Version: 3.0.11-1~deb12u1
Description: TLS
 continued line: not a field

Package: removed
Status: deinstall ok config-files
Version: 1.0

Package: zlib1g
Status: install ok installed
Version: 1:1.2.13.dfsg-1
Source: zlib
`

func TestReadImageArchiveOCIMergesLayers(t *testing.T) {
	osr := "ID=debian\nVERSION_ID=\"12\"\n"
	base := mkTar(t, []tarEntry{{name: "usr/lib/os-release", body: osr}, {name: "etc/os-release", link: "../usr/lib/os-release"},
		{name: "var/lib/dpkg/status", body: dpkgBase}, {name: "bin/sh", body: "elf"}})
	// The upper layer upgrades openssl (a new status file) and deletes an old apk database left by a mistake.
	upgraded := strings.Replace(dpkgBase, "3.0.11-1~deb12u1", "3.0.15-1~deb12u1", 2)
	upper := gz(mkTar(t, []tarEntry{{name: "./var/lib/dpkg/status", body: upgraded}, {name: "lib/apk/db/.wh.installed"}}))
	mid := mkTar(t, []tarEntry{{name: "lib/apk/db/installed", body: "P:busybox\nV:1.0-r0\n\n"}})
	empty := mkTar(t, nil)
	digest := func(i int) string { return "blobs/sha256/" + strings.Repeat(string(rune('0'+i)), 64) }
	manifest, _ := json.Marshal([]map[string]any{{"Config": digest(9), "RepoTags": []string{"x:1"},
		"Layers": []string{digest(1), digest(2), digest(4), digest(3)}}})
	arch := mkTar(t, []tarEntry{{name: "oci-layout", body: `{"imageLayoutVersion":"1.0.0"}`},
		{name: digest(9), body: strings.Repeat(`{"config":{}}`, 80)},
		{name: digest(3), body: string(upper)}, {name: digest(1), body: string(base)}, {name: digest(2), body: string(mid)},
		{name: digest(4), body: string(empty)}, {name: "manifest.json", body: string(manifest)}})
	c, err := ReadImageArchive(bytes.NewReader(arch))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Files[pAPKInstalled]; ok {
		t.Error("whited-out apk database survived")
	}
	f, note := ImageFacts(c)
	if note != "" || f.OS.ID != "debian" || f.OS.VersionID != "12" {
		t.Fatalf("facts: %+v %q", f.OS, note)
	}
	if len(f.Packages) != 2 || f.Packages[0].Name != "libssl3" || f.Packages[0].SrcName != "openssl" || f.Packages[0].SrcVersion != "3.0.15-1~deb12u1" ||
		f.Packages[1].SrcName != "zlib" || f.Packages[1].SrcVersion != "1:1.2.13.dfsg-1" {
		t.Fatalf("packages: %+v", f.Packages)
	}
}

func TestReadImageArchiveLegacyLayoutAndOpaqueDirs(t *testing.T) {
	l1 := mkTar(t, []tarEntry{{name: "etc/os-release", body: "ID=distroless\n"}, {name: "var/lib/dpkg/status.d/base", body: "Package: base-files\nVersion: 12.4\n"},
		{name: "var/lib/dpkg/status.d/old", body: "Package: old\nVersion: 1\n"}, {name: "var/lib/dpkg/status.d/base.md5sums", body: "x"}})
	l2 := mkTar(t, []tarEntry{{name: "var/lib/dpkg/status.d/.wh..wh..opq"}, {name: "var/lib/dpkg/status.d/libc6", body: "Package: libc6\nVersion: 2.36-9\nSource: glibc\n"}})
	manifest := `[{"Config":"c.json","Layers":["aaa/layer.tar","bbb/layer.tar"]}]`
	arch := mkTar(t, []tarEntry{{name: "aaa/layer.tar", body: string(l1)}, {name: "blobs/sha256/bbb", body: string(l2)},
		{name: "bbb/layer.tar", link: "../blobs/sha256/bbb"}, {name: "manifest.json", body: manifest}})
	c, err := ReadImageArchive(bytes.NewReader(arch))
	if err != nil {
		t.Fatal(err)
	}
	f, _ := ImageFacts(c)
	if len(f.Packages) != 1 || f.Packages[0].Name != "libc6" || f.Packages[0].SrcName != "glibc" {
		t.Fatalf("opaque status.d: %+v", f.Packages)
	}
}

func TestImageFactsNotes(t *testing.T) {
	if _, note := ImageFacts(&ImageContent{Files: map[string][]byte{}}); !strings.Contains(note, "scratch") {
		t.Errorf("scratch: %q", note)
	}
	if _, note := ImageFacts(&ImageContent{Files: map[string][]byte{pOSRelease: []byte("ID=rhel\n"), "var/lib/rpm/rpmdb.sqlite": nil}}); !strings.Contains(note, "RPM") {
		t.Errorf("rpm: %q", note)
	}
	f, note := ImageFacts(&ImageContent{Files: map[string][]byte{pOSRelease: []byte("ID=alpine\nVERSION_ID=3.18.4\n"),
		pAPKInstalled: []byte("C:Q1abc\nP:libcrypto3\nV:3.1.4-r0\nA:x86_64\no:openssl\n\nP:musl\nV:1.2.4-r2\n")}})
	if note != "" || len(f.Packages) != 2 || f.Packages[0].SrcName != "openssl" || f.Packages[1].SrcName != "musl" {
		t.Fatalf("apk: %+v %q", f.Packages, note)
	}
}

func TestReadImageArchiveRejectsBrokenArchives(t *testing.T) {
	if _, err := ReadImageArchive(bytes.NewReader(mkTar(t, []tarEntry{{name: "x", body: "y"}}))); err == nil {
		t.Error("archive without manifest accepted")
	}
	arch := mkTar(t, []tarEntry{{name: "manifest.json", body: `[{"Layers":["missing/layer.tar"]}]`}})
	if _, err := ReadImageArchive(bytes.NewReader(arch)); err == nil {
		t.Error("missing layer accepted")
	}
}

func TestLimitedReaderFailsPastTheLimit(t *testing.T) {
	r := &limitedReader{r: strings.NewReader("0123456789"), n: 4}
	b, err := io.ReadAll(r)
	if !errors.Is(err, ErrStreamLimit) || len(b) > 5 {
		t.Fatalf("%q %v", b, err)
	}
	r = &limitedReader{r: strings.NewReader("0123"), n: 4}
	if b, err := io.ReadAll(r); err != nil || string(b) != "0123" {
		t.Fatalf("exact: %q %v", b, err)
	}
}

// FuzzImageArchive: archives come from the audited host, so a hostile image must not crash or hang the reader.
func FuzzImageArchive(f *testing.F) {
	layer := mkTar(&testing.T{}, []tarEntry{{name: "etc/os-release", body: "ID=debian\nVERSION_ID=12\n"},
		{name: "var/lib/dpkg/status", body: dpkgBase}, {name: "var/lib/dpkg/.wh.status"}, {name: "lib/apk/db/.wh..wh..opq"}})
	f.Add(mkTar(&testing.T{}, []tarEntry{{name: "l.tar", body: string(layer)}, {name: "x", link: "../../l.tar"},
		{name: "manifest.json", body: `[{"Layers":["x"]}]`}}))
	f.Add(mkTar(&testing.T{}, []tarEntry{{name: "g", body: string(gz(layer))}, {name: "manifest.json", body: `[{"Layers":["g"]}]`}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ReadImageArchive(bytes.NewReader(b))
		if err == nil {
			ImageFacts(c)
		}
		ParseDpkgStatus(string(b))
		ParseAPKInstalled(string(b))
	})
}
