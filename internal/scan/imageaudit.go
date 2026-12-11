package scan

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"babylon/internal/audit"
	"babylon/internal/correlate"
	"babylon/internal/model"
	"babylon/internal/store"
)

const checkImageAudit = "container-image-audit"

// ImageAudit configures the opt-in container image audit (#147). Each image is streamed from the host once, so the
// limits bound the traffic and the time spent per host.
type ImageAudit struct {
	Enabled   bool
	MaxBytes  int64         // images larger than this (Docker's reported size) are skipped; 0 = 2 GiB
	MaxImages int           // at most this many images per host; 0 = 25
	PerImage  time.Duration // stream timeout per image; 0 = 5 minutes
}

func (c ImageAudit) maxBytes() int64 {
	if c.MaxBytes > 0 {
		return c.MaxBytes
	}
	return 2 << 30
}

func (c ImageAudit) maxImages() int {
	if c.MaxImages > 0 {
		return c.MaxImages
	}
	return 25
}

func (c ImageAudit) perImage() time.Duration {
	if c.PerImage > 0 {
		return c.PerImage
	}
	return 5 * time.Minute
}

// budget is the extra time a host's audit may take when images are read.
func (c ImageAudit) budget() time.Duration {
	if !c.Enabled {
		return 0
	}
	return time.Duration(c.maxImages()) * c.perImage()
}

// imageAudit lists the host's local images and matches each image's packages against the distribution's advisories.
// Findings name the image; an image is a build artefact, so a finding says what any container started from it runs.
func imageAudit(ctx, bg context.Context, st *store.Store, cfg ImageAudit, scanID, assetID int64, addr string, run audit.Runner, facts *audit.Facts) error {
	record := func(state, reason string) error {
		return st.RecordCheckRun(bg, scanID, assetID, checkImageAudit, state, reason)
	}
	streamer, ok := run.(audit.Streamer)
	if !ok {
		return record("skipped", "this connection cannot stream image archives")
	}
	out, _ := run.Run(ctx, audit.CmdDockerImages)
	images := audit.ParseImages(out)
	if len(images) == 0 {
		if facts.Docker == nil {
			return record("skipped", "Docker is not installed or the audit account cannot use it (add it to the docker group to audit images)")
		}
		return record("ran", "no local images")
	}
	inUse := map[string][]string{}
	if facts.Docker != nil {
		for _, c := range facts.Docker.Containers {
			inUse[c.Image] = append(inUse[c.Image], c.Name)
		}
	}
	var notes []string
	audited, total := 0, 0
	for i, im := range images {
		if i >= cfg.maxImages() {
			notes = append(notes, fmt.Sprintf("%d more images not read (limit %d per host)", len(images)-i, cfg.maxImages()))
			break
		}
		if ctx.Err() != nil {
			notes = append(notes, "stopped: "+ctx.Err().Error())
			break
		}
		if im.Size > cfg.maxBytes() {
			notes = append(notes, fmt.Sprintf("%s: skipped, %d MiB is over the %d MiB limit", im.Name(), im.Size>>20, cfg.maxBytes()>>20))
			continue
		}
		cmd, ok := audit.ImageSaveCommand(im.ID)
		if !ok {
			continue
		}
		var content *audit.ImageContent
		err := streamer.Stream(ctx, cmd, cfg.maxBytes()+cfg.maxBytes()/4, cfg.perImage(), func(r io.Reader) error {
			var err error
			content, err = audit.ReadImageArchive(r)
			return err
		})
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: not read (%v)", im.Name(), err))
			continue
		}
		f, note := audit.ImageFacts(content)
		if note != "" {
			notes = append(notes, im.Name()+": "+note)
			continue
		}
		vulns, stats, err := audit.MatchPackages(bg, st, f)
		if err != nil {
			return err
		}
		if stats.Unsupported != "" {
			notes = append(notes, im.Name()+": "+stats.Unsupported)
			continue
		}
		audited++
		users := usersOf(im, inUse)
		for _, fd := range imageFindings(bg, st, addr, im, f, users, vulns) {
			if err := st.RecordFinding(bg, scanID, fd); err != nil {
				return err
			}
			total++
		}
	}
	reason := fmt.Sprintf("%d of %d images audited; %d findings", audited, len(images), total)
	if len(notes) > 0 {
		reason += "; " + strings.Join(notes, "; ")
	}
	if n, _, _ := st.CountOSV(bg); n == 0 {
		reason += "; no OSV data indexed (run: babylon update-feeds --only osv): results are incomplete"
	}
	return record("ran", reason)
}

func usersOf(im audit.Image, inUse map[string][]string) []string {
	var users []string
	for _, ref := range append(append([]string{}, im.Tags...), im.ID, strings.TrimPrefix(im.ID, "sha256:")[:12]) {
		users = append(users, inUse[ref]...)
	}
	sort.Strings(users)
	return users
}

// imageFindings re-labels package findings for an image: identity, title and grouping carry the image name, so the
// same package in the host and in an image (or in two images) stays separate, and the remediation is a rebuild.
func imageFindings(ctx context.Context, st *store.Store, addr string, im audit.Image, f *audit.Facts, users []string, vulns []audit.PkgVuln) []model.Finding {
	name := im.Name()
	os := strings.TrimSpace(f.OS.ID + " " + f.OS.VersionID)
	var out []model.Finding
	for _, fd := range packageFindings(ctx, st, addr, vulns) {
		fd.Fingerprint = correlate.Fingerprint(addr, 0, "image:"+name+"|"+fd.Product, fd.CVEs, "image:"+fd.EngineRef)
		fd.Title += " in image " + name
		fd.Family = "Container image"
		fd.Engine = "image-audit"
		fd.Product = fd.Product + " (image " + name + ")"
		fd.Synopsis = "The container image " + name + " (" + os + ") on this host contains an outdated package. " + fd.Synopsis
		fd.Remediation = "Rebuild " + name + " from an updated base image (or upgrade the package in its Dockerfile), push it, and recreate the containers that use it. In the image: " + fd.Remediation
		ev := fmt.Sprintf("Image %s (%s, tags: %s)\nRead from `docker image save`: the image's own package database, merged across its layers.", name, im.ID, strings.Join(im.Tags, ", "))
		if len(users) > 0 {
			ev += "\nRunning containers using it: " + strings.Join(users, ", ")
		} else {
			ev += "\nNo running container uses it at the time of the audit."
		}
		fd.Evidence = ev + "\n" + fd.Evidence
		out = append(out, fd)
	}
	return out
}
