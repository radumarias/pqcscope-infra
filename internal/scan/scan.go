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

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/scan/nginx"
	"github.com/radumarias/pqcscope-infra/internal/scan/sshd"
)

// Limits applied to every scan.
const (
	MaxFileSize = 1 << 20 // 1 MiB
	MaxFiles    = 200000
	MaxDepth    = 64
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
	TooLarge      int  // skipped: above MaxFileSize
	Binary        int  // skipped: contains a NUL byte
	Unreadable    int  // skipped: read error
	TooDeep       int  // directories not entered: deeper than MaxDepth
	HelmSkipped   int  // nginx-candidate files skipped: inside a Helm chart
	Truncated     bool // walk stopped at MaxFiles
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
		if classify(rel) == kindNginx && inChart(charts, rel) {
			stats.HelmSkipped++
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
	if fi.Size() > MaxFileSize {
		stats.TooLarge++
		return nil
	}
	src, err := readBounded(disk)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			stats.TooLarge++
		} else {
			stats.Unreadable++
		}
		return nil
	}
	if bytes.IndexByte(src[:min(len(src), 8192)], 0) >= 0 {
		stats.Binary++
		return nil
	}
	stats.FilesAnalyzed++
	return Analyze(rel, src)
}

// Analyze runs the detector for rel's file kind over src. It returns nil for
// files no detector recognises. rel should use forward slashes.
func Analyze(rel string, src []byte) []result.Result {
	switch classify(rel) {
	case kindSSH:
		if sshd.Likely(src) {
			return sshd.Analyze(rel, src)
		}
	case kindNginx:
		if nginx.Likely(src) {
			return nginx.Analyze(rel, src)
		}
	}
	return nil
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

func readBounded(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFileSize {
		return nil, errTooLarge
	}
	return b, nil
}

type fileKind int

const (
	none fileKind = iota
	kindSSH
	kindNginx
)

var nginxExts = map[string]bool{
	".conf": true, ".vhost": true, ".nginx": true, ".inc": true,
	".j2": true, ".tpl": true, ".tmpl": true, ".template": true,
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
	if strings.HasPrefix(base, "nginx") || nginxExts[ext] {
		return kindNginx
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
