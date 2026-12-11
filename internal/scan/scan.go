// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package scan walks a directory tree and runs the surface detectors over the
// files they recognise.
//
// The walk is bounded so that a hostile or accidental tree cannot exhaust the
// scanner: files above MaxFileSize are skipped, the walk stops after MaxFiles
// files and does not descend below MaxDepth, symbolic links and special files
// are never followed or read, and no detector recurses.
package scan

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/pcap"
	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/scan/ansible"
	"github.com/radumarias/pqcscope-infra/internal/scan/apache"
	"github.com/radumarias/pqcscope-infra/internal/scan/caddy"
	"github.com/radumarias/pqcscope-infra/internal/scan/database"
	"github.com/radumarias/pqcscope-infra/internal/scan/envoy"
	"github.com/radumarias/pqcscope-infra/internal/scan/haproxy"
	"github.com/radumarias/pqcscope-infra/internal/scan/ipsec"
	"github.com/radumarias/pqcscope-infra/internal/scan/nginx"
	"github.com/radumarias/pqcscope-infra/internal/scan/openvpn"
	"github.com/radumarias/pqcscope-infra/internal/scan/sshd"
	"github.com/radumarias/pqcscope-infra/internal/scan/stack"
	"github.com/radumarias/pqcscope-infra/internal/scan/wireguard"
	"github.com/radumarias/pqcscope-infra/internal/targets"
)

// Limits applied to every scan.
const (
	MaxFileSize = 1 << 20 // 1 MiB
	// MaxCaptureSize bounds packet captures (.pcap, .pcapng, .cap), which
	// are read offline only (I4).
	MaxCaptureSize = 64 << 20 // 64 MiB
	MaxFiles       = 200000
	MaxDepth       = 64
)

// Variables so tests can lower them; production code never changes them.
var (
	maxFiles = MaxFiles
	maxDepth = MaxDepth
)

// Stats describes what a scan looked at.
type Stats struct {
	FilesSeen     int  // regular files visited
	FilesAnalyzed int  // files handed to a detector
	TooLarge      int  // skipped: above MaxFileSize (MaxCaptureSize for captures)
	Binary        int  // skipped: contains a NUL byte
	Unreadable    int  // skipped: read error
	TooDeep       int  // directories not entered: deeper than MaxDepth
	HelmSkipped   int  // nginx-candidate files skipped: inside a Helm chart
	Truncated     bool // walk stopped at MaxFiles
	// Ratings holds the pq-on and pq-available ratings (I2). Classical-only
	// ratings mirror findings; see RatingsFrom.
	Ratings []Rating
	// Candidates holds probe-target candidates (I1, --emit-targets). They
	// are not findings and never feed --fail-on.
	Candidates []targets.Candidate
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, ".terraform": true,
}

// SkipDir reports whether a directory with this base name is never entered.
// The certificate scanner shares it so both walks cover the same tree.
func SkipDir(name string) bool { return skipDirs[name] }

// Scan scans root, which may be a directory or a single file. File paths in
// the results are relative to root (to its parent for a single file) and use
// forward slashes.
func Scan(root string) ([]result.Result, Stats, error) {
	var (
		out   []result.Result
		stats Stats
	)
	info, err := os.Lstat(root)
	if err != nil {
		return nil, stats, err
	}
	if info.Mode().IsRegular() {
		out = analyzeFile(root, filepath.Base(root), info, &stats)
		out, stats.Ratings = splitRatings(out)
		stats.Candidates = targets.Finalize(stats.Candidates, out)
		result.Sort(out)
		return out, stats, nil
	}
	if !info.IsDir() {
		// A symlink or special file given as the root: resolve a symlink to a
		// directory once, since the user named it explicitly.
		if info.Mode()&fs.ModeSymlink == 0 {
			return nil, stats, errors.New("scan: root is not a regular file or directory")
		}
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			return nil, stats, err
		}
		root = resolved
	}

	// Helm chart directories (holding Chart.yaml), as slash paths relative to
	// root ("." for root itself). Files below them are Go templates rendered
	// by Helm (templates/*.tpl, *.yaml), not nginx configs: the Kubernetes
	// and Helm scanner covers them, and the nginx detector skips them.
	charts := map[string]bool{}
	errStop := errors.New("stop")
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				stats.Unreadable++
				return fs.SkipDir
			}
			stats.Unreadable++
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				if isChartDir(p) {
					charts["."] = true
				}
				return nil
			}
			if skipDirs[d.Name()] {
				return fs.SkipDir
			}
			if strings.Count(rel, "/")+1 > maxDepth {
				stats.TooDeep++
				return fs.SkipDir
			}
			if isChartDir(p) {
				charts[rel] = true
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlinks, devices, sockets, pipes
		}
		if stats.FilesSeen >= maxFiles {
			stats.Truncated = true
			return errStop
		}
		stats.FilesSeen++
		if k := classify(rel); (k == kindNginx || k == kindYAML) && inChart(charts, rel) {
			if k == kindNginx {
				stats.HelmSkipped++
			}
			return nil
		}
		fi, ierr := d.Info()
		if ierr != nil {
			stats.Unreadable++
			return nil
		}
		out = append(out, analyzeFile(p, rel, fi, &stats)...)
		return nil
	})
	out, stats.Ratings = splitRatings(out)
	SortRatings(stats.Ratings)
	stats.Candidates = targets.Finalize(stats.Candidates, out)
	if walkErr != nil && !errors.Is(walkErr, errStop) {
		return out, stats, walkErr
	}
	result.Sort(out)
	return out, stats, nil
}

// analyzeFile reads the file at disk (bounded) and runs the detector chosen
// from rel. Results carry rel as their File.
func analyzeFile(disk, rel string, fi fs.FileInfo, stats *Stats) []result.Result {
	kind := classify(rel)
	if kind == none {
		return nil
	}
	limit := int64(MaxFileSize)
	if kind == kindPcap {
		limit = MaxCaptureSize
	}
	if fi.Size() > limit {
		stats.TooLarge++
		return nil
	}
	src, err := readBounded(disk, limit)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			stats.TooLarge++
		} else {
			stats.Unreadable++
		}
		return nil
	}
	if kind != kindPcap && bytes.IndexByte(src[:min(len(src), 8192)], 0) >= 0 {
		stats.Binary++
		return nil
	}
	out, recognized := detect(kind, rel, src)
	stats.Candidates = append(stats.Candidates, candidates(kind, rel, src)...)
	if recognized {
		stats.FilesAnalyzed++
	}
	return out
}

// Analyze runs the detector for rel's file kind over src. It returns nil for
// files no detector recognises. rel should use forward slashes.
func Analyze(rel string, src []byte) []result.Result {
	out, _ := detect(classify(rel), rel, src)
	out, _ = splitRatings(out)
	result.Sort(out)
	return out
}

// detect runs the detectors for kind. recognized reports whether the file
// counts as an analysed config file: always for the path-identified kinds,
// and for YAML and JSON only when a detector recognised the contents.
func detect(kind fileKind, rel string, src []byte) (out []result.Result, recognized bool) {
	switch kind {
	case kindPcap:
		// Offline only: the capture is parsed, nothing is connected to.
		if !pcap.IsCapture(src) {
			return nil, false
		}
		return pcap.Analyze(rel, src), true
	case kindSSH:
		if sshd.Likely(src) {
			out = sshd.Analyze(rel, src)
		}
		return out, true
	case kindNginx:
		// Generic server config (.conf, templates): nginx, Apache httpd and
		// HAProxy share the extensions, so each detector checks its own
		// directives.
		if nginx.Likely(src) {
			out = append(out, nginx.Analyze(rel, src)...)
		}
		if apache.Likely(src) {
			out = append(out, apache.Analyze(rel, src)...)
		}
		if haproxy.Likely(src) {
			out = append(out, haproxy.Analyze(rel, src)...)
		}
		// VPN and database configs share the same extensions.
		if ipsec.Likely(src) {
			out = append(out, ipsec.Analyze(rel, src)...)
		}
		if openvpn.Likely(src) {
			out = append(out, openvpn.Analyze(rel, src)...)
		}
		if wireguard.Likely(src) {
			out = append(out, wireguard.Analyze(rel, src)...)
		}
		if database.Likely(src) {
			out = append(out, database.Analyze(rel, src)...)
		}
		return out, true
	case kindHAProxy:
		if haproxy.Likely(src) {
			out = haproxy.Analyze(rel, src)
		}
		return out, true
	case kindCaddy:
		if strings.HasSuffix(strings.ToLower(rel), ".json") && !bytes.Contains(src, []byte("tls_connection_policies")) {
			return nil, false
		}
		if caddy.Likely(src) {
			out = caddy.Analyze(rel, src)
		}
		return out, true
	case kindGoMod:
		return stack.GoMod(rel, src), true
	case kindDockerfile:
		return stack.Dockerfile(rel, src), true
	case kindYAML:
		if envoy.Likely(src) {
			out = append(out, envoy.Analyze(rel, src)...)
			recognized = true
		}
		if bytes.Contains(src, []byte("disabledProtocols")) {
			out = append(out, database.Analyze(rel, src)...)
			recognized = true
		}
		if ansible.Likely(rel, src) {
			out = append(out, ansible.Analyze(rel, src)...)
			recognized = true
		}
		return out, recognized
	}
	return nil, false
}

// isChartDir reports whether dir holds a Chart.yaml regular file.
func isChartDir(dir string) bool {
	fi, err := os.Lstat(filepath.Join(dir, "Chart.yaml"))
	return err == nil && fi.Mode().IsRegular()
}

// inChart reports whether the slash path rel (relative to the scan root) is
// below one of the chart directories.
func inChart(charts map[string]bool, rel string) bool {
	if len(charts) == 0 {
		return false
	}
	if charts["."] {
		return true
	}
	for dir := path.Dir(rel); dir != "." && dir != "/" && dir != ""; dir = path.Dir(dir) {
		if charts[dir] {
			return true
		}
	}
	return false
}

var errTooLarge = errors.New("file too large")

func readBounded(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errTooLarge
	}
	return b, nil
}

type fileKind int

const (
	none fileKind = iota
	kindSSH
	kindNginx      // generic server config: nginx, Apache httpd, HAProxy
	kindHAProxy    // haproxy*.cfg
	kindCaddy      // Caddyfile, caddy*.json
	kindYAML       // .yaml, .yml, .json: Envoy, Ansible
	kindGoMod      // go.mod: stack pinning
	kindDockerfile // Dockerfile, Containerfile: stack pinning
	kindPcap       // .pcap, .pcapng, .cap: offline handshake capture (I4)
)

var nginxExts = map[string]bool{
	".conf": true, ".vhost": true, ".nginx": true, ".inc": true,
	".j2": true, ".tpl": true, ".tmpl": true, ".template": true,
	".ovpn": true, ".cnf": true, // OpenVPN, MySQL/MariaDB
}

var nginxDirs = map[string]bool{
	"nginx": true, "conf.d": true, "sites-available": true, "sites-enabled": true,
	"snippets": true, "vhosts.d": true,
}

// classify picks a detector from the relative path alone.
func classify(rel string) fileKind {
	rel = strings.ToLower(rel)
	dir, base := path.Split(rel)
	dir = strings.TrimSuffix(dir, "/")
	parent := path.Base(dir)
	ext := path.Ext(base)

	if strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "ssh_config") {
		return kindSSH
	}
	if (parent == "sshd_config.d" || parent == "ssh_config.d") && ext == ".conf" {
		return kindSSH
	}
	if ext == ".pcap" || ext == ".pcapng" || ext == ".cap" {
		return kindPcap
	}
	if stack.IsGoMod(base) {
		return kindGoMod
	}
	if stack.IsDockerfile(base) {
		return kindDockerfile
	}
	if strings.HasPrefix(base, "haproxy") || (parent == "haproxy" && ext == ".cfg") {
		return kindHAProxy
	}
	if strings.HasPrefix(base, "caddyfile") || ext == ".caddyfile" || (strings.HasPrefix(base, "caddy") && ext == ".json") {
		return kindCaddy
	}
	if strings.HasPrefix(base, "nginx") || nginxExts[ext] || base == "my.ini" {
		return kindNginx
	}
	if ext == ".yaml" || ext == ".yml" || ext == ".json" {
		return kindYAML
	}
	if ext == "" {
		for _, seg := range strings.Split(dir, "/") {
			if nginxDirs[seg] {
				return kindNginx
			}
		}
	}
	return none
}

// candidates runs the probe-target extractors (I1) for kind. Extraction is
// path- and text-only and never resolves or contacts a host.
func candidates(kind fileKind, rel string, src []byte) []targets.Candidate {
	switch kind {
	case kindSSH:
		return sshd.Targets(rel, src)
	case kindNginx:
		if bytes.Contains(src, []byte("listen")) && bytes.Contains(src, []byte("server")) {
			return nginx.Targets(rel, src)
		}
	}
	return nil
}
