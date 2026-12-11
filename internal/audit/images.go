package audit

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Container images on an audited host (#147). The audit lists the host's local images, then reads each image's
// package database from the stream `docker image save <id>` writes: Babylon parses the archive itself, in memory, and
// keeps only a handful of small files (os-release and the dpkg/apk databases). Nothing is unpacked on the host, no
// container is created or started, and the only per-image command is `docker image save sha256:<64 hex>` (checked by
// IsImageSave), so no image name or other host-supplied text reaches a shell. The Docker socket is needed, as for the
// running-container checks: the audit account must be in the docker group (this path never uses sudo).

// cmdDockerImages lists local images: one line per image, "id|tag,tag|size in bytes|os".
const cmdDockerImages = `docker image ls -q --no-trunc 2>/dev/null | sort -u | xargs -r docker image inspect --format '{{.Id}}|{{join .RepoTags ","}}|{{.Size}}|{{.Os}}' 2>/dev/null`

func init() { allow(cmdDockerImages) }

// CmdDockerImages is exported for the scan stage.
const CmdDockerImages = cmdDockerImages

var imageIDRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

const imageSavePrefix = "docker image save "

// ImageSaveCommand returns the command that streams one image, or false when id is not a full image digest.
func ImageSaveCommand(id string) (string, bool) {
	if !imageIDRe.MatchString(id) {
		return "", false
	}
	return imageSavePrefix + id, true
}

// IsImageSave reports whether cmd is exactly an image-save command for a full digest. It is the only command a
// Streamer runs.
func IsImageSave(cmd string) bool {
	id, ok := strings.CutPrefix(cmd, imageSavePrefix)
	return ok && imageIDRe.MatchString(id)
}

// Streamer is implemented by runners that can hand a command's stdout to fn as a stream, for output too large to
// hold (image archives). Only IsImageSave commands are accepted. The stream is cut after limit bytes (an error) and
// the command is stopped after timeout.
type Streamer interface {
	Stream(ctx context.Context, cmd string, limit int64, timeout time.Duration, fn func(io.Reader) error) error
}

// ErrStreamLimit is returned when a stream is longer than its limit.
var ErrStreamLimit = errors.New("audit: output is larger than the limit")

// limitedReader returns ErrStreamLimit instead of a silent EOF once more than n bytes were read.
type limitedReader struct {
	r io.Reader
	n int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n < 0 {
		return 0, ErrStreamLimit
	}
	if int64(len(p)) > l.n+1 {
		p = p[:l.n+1]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	if l.n < 0 {
		return n, ErrStreamLimit
	}
	return n, err
}

// Image is one local image.
type Image struct {
	ID   string
	Tags []string
	Size int64
	OS   string
}

// Name is the image's first tag, or its short ID for an untagged image.
func (i Image) Name() string {
	if len(i.Tags) > 0 {
		return i.Tags[0]
	}
	return strings.TrimPrefix(i.ID, "sha256:")[:12]
}

// ParseImages parses cmdDockerImages output. Lines without a full digest are dropped.
func ParseImages(s string) []Image {
	seen := map[string]bool{}
	var out []Image
	for _, line := range strings.Split(s, "\n") {
		p := strings.Split(strings.TrimSpace(line), "|")
		if len(p) < 4 || !imageIDRe.MatchString(p[0]) || seen[p[0]] {
			continue
		}
		seen[p[0]] = true
		im := Image{ID: p[0], OS: p[3]}
		im.Size, _ = strconv.ParseInt(p[2], 10, 64)
		for _, t := range strings.Split(p[1], ",") {
			if t = strings.TrimSpace(t); t != "" && t != "<none>:<none>" {
				im.Tags = append(im.Tags, t)
			}
		}
		sort.Strings(im.Tags)
		out = append(out, im)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// imageFiles are the paths kept from image layers. status.d holds distroless images' per-package dpkg records.
const (
	pOSRelease    = "etc/os-release"
	pOSReleaseUsr = "usr/lib/os-release"
	pDpkgStatus   = "var/lib/dpkg/status"
	pDpkgStatusD  = "var/lib/dpkg/status.d/"
	pAPKInstalled = "lib/apk/db/installed"
	pRPMDir       = "var/lib/rpm/"
	maxKeptFile   = 32 << 20
)

func keptPath(p string) bool {
	switch p {
	case pOSRelease, pOSReleaseUsr, pDpkgStatus, pAPKInstalled:
		return true
	}
	if strings.HasPrefix(p, pDpkgStatusD) && !strings.HasSuffix(p, ".md5sums") && !strings.Contains(p[len(pDpkgStatusD):], "/") {
		return true
	}
	return strings.HasPrefix(p, pRPMDir) && !strings.Contains(p[len(pRPMDir):], "/")
}

type layerFile struct {
	data []byte
	link string
}

type layer struct {
	files    map[string]layerFile
	whiteout []string // paths removed from lower layers
	opaque   []string // directories whose lower contents are hidden
	err      error
}

// ImageContent is what the audit keeps of an image: the merged view of the kept paths.
type ImageContent struct {
	Files  map[string][]byte
	Layers int
	Notes  []string
}

// ReadImageArchive reads a `docker image save` archive (Docker's legacy layout or OCI layout, layers plain or
// gzip-compressed) and returns the kept files as the top layer sees them.
func ReadImageArchive(r io.Reader) (*ImageContent, error) {
	outer := tar.NewReader(r)
	layers := map[string]*layer{}
	links := map[string]string{}
	var manifest []byte
	for {
		h, err := outer.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading image archive: %w", err)
		}
		name := cleanTarPath(h.Name)
		switch {
		case h.Typeflag == tar.TypeSymlink:
			links[name] = cleanTarPath(path.Join(path.Dir(name), h.Linkname)) // #nosec G305 -- only a map key: nothing is written to disk
		case h.Typeflag != tar.TypeReg:
		case name == "manifest.json":
			manifest, err = io.ReadAll(io.LimitReader(outer, 1<<20))
			if err != nil {
				return nil, err
			}
		case h.Size > 0:
			if l := readLayer(outer); l != nil {
				layers[name] = l
			}
		}
	}
	var m []struct{ Layers []string }
	if err := json.Unmarshal(manifest, &m); err != nil || len(m) == 0 {
		return nil, fmt.Errorf("image archive has no readable manifest.json")
	}
	merged := map[string]layerFile{}
	c := &ImageContent{Files: map[string][]byte{}, Layers: len(m[0].Layers)}
	for _, lp := range m[0].Layers {
		lp = cleanTarPath(lp)
		for i := 0; i < 8 && links[lp] != ""; i++ {
			lp = links[lp]
		}
		l := layers[lp]
		if l == nil {
			return nil, fmt.Errorf("layer %s is missing from the archive", lp)
		}
		if l.err != nil {
			return nil, fmt.Errorf("layer %s: %w", lp, l.err)
		}
		for _, d := range l.opaque {
			for p := range merged {
				if strings.HasPrefix(p, d) {
					delete(merged, p)
				}
			}
		}
		for _, p := range l.whiteout {
			delete(merged, p)
			for q := range merged {
				if strings.HasPrefix(q, p+"/") {
					delete(merged, q)
				}
			}
		}
		for p, f := range l.files {
			merged[p] = f
		}
	}
	for p, f := range merged {
		if f.link != "" {
			continue
		}
		c.Files[p] = f.data
	}
	// /etc/os-release is usually a symlink to ../usr/lib/os-release.
	if _, ok := c.Files[pOSRelease]; !ok {
		if d, ok := c.Files[pOSReleaseUsr]; ok {
			c.Files[pOSRelease] = d
		}
	}
	return c, nil
}

func cleanTarPath(p string) string {
	p = path.Clean("/" + p)
	return strings.TrimPrefix(p, "/")
}

// readLayer reads one layer tar (plain or gzip). It returns nil when the entry is not a layer at all (an image
// config or index JSON).
func readLayer(r io.Reader) *layer {
	br := bufio.NewReaderSize(r, 1<<16)
	magic, _ := br.Peek(4)
	var src io.Reader = br
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(br)
		if err != nil {
			return &layer{err: err}
		}
		defer gz.Close()
		src = gz
	case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return &layer{err: errors.New("zstd-compressed layers are not supported")}
	}
	tr := tar.NewReader(src)
	l := &layer{files: map[string]layerFile{}}
	first := true
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return l // an empty layer is a tar with only its end marker
		}
		if err != nil {
			if first {
				return nil // not a tar: a JSON blob
			}
			l.err = err
			return l
		}
		first = false
		name := cleanTarPath(h.Name)
		dir, base := path.Split(name)
		if base == ".wh..wh..opq" {
			if keptDir(dir) {
				l.opaque = append(l.opaque, dir)
			}
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			p := dir + strings.TrimPrefix(base, ".wh.")
			if keptPath(p) || keptDir(p+"/") {
				l.whiteout = append(l.whiteout, p)
			}
			continue
		}
		if !keptPath(name) {
			continue
		}
		switch h.Typeflag {
		case tar.TypeSymlink:
			l.files[name] = layerFile{link: h.Linkname}
		case tar.TypeReg:
			data, err := io.ReadAll(io.LimitReader(tr, maxKeptFile))
			if err != nil {
				l.err = err
				return l
			}
			l.files[name] = layerFile{data: data}
		}
	}
}

// keptDir reports whether a directory can contain kept paths (so its whiteout or opaque marker matters).
func keptDir(d string) bool {
	for _, k := range []string{pOSRelease, pDpkgStatus, pDpkgStatusD, pAPKInstalled, pRPMDir} {
		if strings.HasPrefix(k, d) {
			return true
		}
	}
	return false
}

// ImageFacts turns an image's kept files into facts the package matcher understands. The returned note explains
// why packages could not be read (empty when they were).
func ImageFacts(c *ImageContent) (*Facts, string) {
	f := &Facts{OS: ParseOSRelease(string(c.Files[pOSRelease]))}
	if d, ok := c.Files[pDpkgStatus]; ok {
		f.Packages = append(f.Packages, ParseDpkgStatus(string(d))...)
	}
	var extra []string
	for p := range c.Files {
		if strings.HasPrefix(p, pDpkgStatusD) {
			extra = append(extra, p)
		}
	}
	sort.Strings(extra)
	for _, p := range extra {
		f.Packages = append(f.Packages, ParseDpkgStatus(string(c.Files[p]))...)
	}
	if d, ok := c.Files[pAPKInstalled]; ok {
		f.Packages = append(f.Packages, ParseAPKInstalled(string(d))...)
	}
	SortPackages(f.Packages)
	if len(f.Packages) > 0 {
		return f, ""
	}
	for p := range c.Files {
		if strings.HasPrefix(p, pRPMDir) {
			return f, "the image uses an RPM database, which image audits do not read yet"
		}
	}
	if f.OS.ID == "" {
		return f, "no os-release and no package database (a scratch or static image)"
	}
	return f, "no dpkg or apk package database in the image"
}

// ParseDpkgStatus reads /var/lib/dpkg/status (or a distroless status.d record): RFC 822-style stanzas. Packages
// without a Status field (distroless) count as installed.
func ParseDpkgStatus(s string) []Package {
	var out []Package
	for _, stanza := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(stanza, "\n") {
			if line == "" || line[0] == ' ' || line[0] == '\t' {
				continue
			}
			if k, v, ok := strings.Cut(line, ":"); ok {
				fields[k] = strings.TrimSpace(v)
			}
		}
		if st, ok := fields["Status"]; ok && st != "install ok installed" {
			continue
		}
		p := Package{Name: fields["Package"], Version: fields["Version"], Arch: fields["Architecture"]}
		if p.Name == "" || p.Version == "" {
			continue
		}
		p.SrcName, p.SrcVersion = p.Name, p.Version
		if src := fields["Source"]; src != "" {
			name, ver, ok := strings.Cut(src, " ")
			p.SrcName = name
			if ok {
				p.SrcVersion = strings.Trim(strings.TrimSpace(ver), "()")
			}
		}
		out = append(out, p)
	}
	return out
}

// ParseAPKInstalled reads Alpine's /lib/apk/db/installed (P: name, V: version, A: arch, o: origin).
func ParseAPKInstalled(s string) []Package {
	var out []Package
	var p Package
	flush := func() {
		if p.Name != "" && p.Version != "" {
			if p.SrcName == "" {
				p.SrcName = p.Name
			}
			p.SrcVersion = p.Version
			out = append(out, p)
		}
		p = Package{}
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		v := line[2:]
		switch line[0] {
		case 'P':
			p.Name = v
		case 'V':
			p.Version = v
		case 'A':
			p.Arch = v
		case 'o':
			p.SrcName = v
		}
	}
	flush()
	return out
}

// runStream is the shared body of the Streamer implementations: start, hand stdout to fn, stop on timeout or
// cancellation. stop kills the command; wait reaps it.
func runStream(ctx context.Context, stdout io.Reader, stderr *limitBuf, limit int64, timeout time.Duration,
	stop func(), wait func() error, fn func(io.Reader) error) error {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	go func() {
		<-tctx.Done()
		if tctx.Err() == context.DeadlineExceeded || ctx.Err() != nil {
			stop()
		}
	}()
	ferr := fn(&limitedReader{r: stdout, n: limit})
	if ferr != nil {
		stop()
	}
	_, _ = io.Copy(io.Discard, stdout) // let the command finish writing (tar padding) before reaping it
	werr := wait()
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case tctx.Err() == context.DeadlineExceeded:
		return fmt.Errorf("stopped after %s", timeout)
	case werr != nil && ferr == nil:
		return fmt.Errorf("%v: %s", werr, strings.TrimSpace(stderr.String()))
	case ferr != nil:
		if msg := strings.TrimSpace(stderr.String()); msg != "" && !errors.Is(ferr, ErrStreamLimit) {
			return fmt.Errorf("%w (%s)", ferr, msg)
		}
		return ferr
	}
	return nil
}
