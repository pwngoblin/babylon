package scan

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"babylon/internal/audit"
	"babylon/internal/store"
)

// imageHost is ubuntuHost with Docker and two local images; Stream serves image archives and records every command.
type imageHost struct {
	mapRunner
	archives map[string][]byte
	streamed []string
}

func (h *imageHost) Stream(_ context.Context, cmd string, limit int64, _ time.Duration, fn func(io.Reader) error) error {
	if !audit.IsImageSave(cmd) {
		return audit.ErrCommandNotAllowed
	}
	h.streamed = append(h.streamed, cmd)
	b, ok := h.archives[strings.TrimPrefix(cmd, "docker image save ")]
	if !ok {
		return io.ErrUnexpectedEOF
	}
	if int64(len(b)) > limit {
		return audit.ErrStreamLimit
	}
	return fn(bytes.NewReader(b))
}

func tarOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range []string{"etc/os-release", "var/lib/dpkg/status", "layer.tar", "manifest.json"} {
		body, ok := files[name]
		if !ok {
			continue
		}
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		io.WriteString(tw, body)
	}
	tw.Close()
	return buf.Bytes()
}

func imageArchive(t *testing.T, osRelease, status string) []byte {
	layer := tarOf(t, map[string]string{"etc/os-release": osRelease, "var/lib/dpkg/status": status})
	return tarOf(t, map[string]string{"layer.tar": string(layer), "manifest.json": `[{"Layers":["layer.tar"]}]`})
}

func TestImageAuditReportsPackagesPerImage(t *testing.T) {
	st, id := cpeStore(t)
	ctx := context.Background()
	if err := st.ReplaceOSVEcosystem(ctx, "Debian", []store.OSVRecord{
		{ID: "DSA-1", Aliases: []string{"CVE-2024-1111"}, Summary: "openssl issue",
			Affected: []store.OSVAffected{{Ecosystem: "Debian:12", Package: "openssl", Introduced: "0", Fixed: "3.0.15-1~deb12u1"}}},
	}, store.FeedInfo{Name: "osv:Debian"}); err != nil {
		t.Fatal(err)
	}
	ingest(t, st, id, "10.0.0.7", "Linux 5.15")
	old, fresh, big := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64), "sha256:"+strings.Repeat("3", 64)
	h := &imageHost{mapRunner: ubuntuHost(), archives: map[string][]byte{}}
	h.mapRunner[audit.CmdDockerImages] = old + "|web:1.0|1000|linux\n" + fresh + "|web:2.0|1000|linux\n" + big + "|huge:1|999999999999|linux\n"
	for _, c := range audit.AllowedCommands() {
		if strings.HasPrefix(c, "docker info") {
			h.mapRunner[c] = "27.3.1\n/app|web:1.0|false|bridge||||[]"
		}
	}
	deb := "ID=debian\nVERSION_ID=\"12\"\n"
	h.archives[old] = imageArchive(t, deb, "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1~deb12u2\n")
	h.archives[fresh] = imageArchive(t, deb, "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.15-1~deb12u1\n")

	cfg := &AuditConfig{Creds: audit.Creds{User: "audit", Password: "pw"}, Images: ImageAudit{Enabled: true, MaxBytes: 1 << 20},
		Connect: func(context.Context, string) (audit.Runner, func(), error) { return h, func() {}, nil }}
	if err := auditHost(ctx, ctx, st, cfg, id, "10.0.0.7"); err != nil {
		t.Fatal(err)
	}
	if len(h.streamed) != 2 {
		t.Errorf("streamed %v; the oversized image must not be read", h.streamed)
	}
	rows, _ := st.ListFindings(ctx, id, "")
	var img []store.FindingRow
	for _, r := range rows {
		if r.Family == "Container image" {
			img = append(img, r)
		}
	}
	if len(img) != 1 || !strings.Contains(img[0].Title, "CVE-2024-1111") || !strings.Contains(img[0].Title, "in image web:1.0") ||
		img[0].Product != "openssl (image web:1.0)" || !strings.Contains(img[0].Remediation, "Rebuild web:1.0") {
		t.Fatalf("image findings: %+v", img)
	}
	runs, _ := st.ListCheckRuns(ctx, id)
	for _, r := range runs {
		if r.CheckID == checkImageAudit && (r.State != "ran" || !strings.Contains(r.Reason, "2 of 3 images audited") || !strings.Contains(r.Reason, "huge:1: skipped")) {
			t.Errorf("check run: %+v", r)
		}
	}
	if !strings.Contains(img[0].Evidence, "Running containers using it: app") {
		t.Errorf("evidence: %s", img[0].Evidence)
	}
}

func TestImageAuditIsOptInAndNeedsDocker(t *testing.T) {
	st, id := cpeStore(t)
	ctx := context.Background()
	ingest(t, st, id, "10.0.0.8", "Linux 5.15")
	h := &imageHost{mapRunner: ubuntuHost()}
	cfg := &AuditConfig{Creds: audit.Creds{User: "audit", Password: "pw"},
		Connect: func(context.Context, string) (audit.Runner, func(), error) { return h, func() {}, nil }}
	if err := auditHost(ctx, ctx, st, cfg, id, "10.0.0.8"); err != nil {
		t.Fatal(err)
	}
	runs, _ := st.ListCheckRuns(ctx, id)
	for _, r := range runs {
		if r.CheckID == checkImageAudit {
			t.Fatalf("image audit ran without --audit-images: %+v", r)
		}
	}
	cfg.Images.Enabled = true
	if err := auditHost(ctx, ctx, st, cfg, id, "10.0.0.8"); err != nil {
		t.Fatal(err)
	}
	runs, _ = st.ListCheckRuns(ctx, id)
	found := false
	for _, r := range runs {
		if r.CheckID == checkImageAudit {
			found = r.State == "skipped" && strings.Contains(r.Reason, "docker group")
		}
	}
	if !found || len(h.streamed) != 0 {
		t.Errorf("no Docker: %+v streamed %v", runs, h.streamed)
	}
}
