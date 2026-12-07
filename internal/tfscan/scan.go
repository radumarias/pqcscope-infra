// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tfscan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/radumarias/pqcscope-infra/internal/result"
)

// Limits applied to every scan (the same values the other surfaces use).
const (
	MaxFileSize = 1 << 20 // 1 MiB
	MaxFiles    = 200000
	MaxDepth    = 64
)

var (
	maxFiles = MaxFiles
	maxDepth = MaxDepth
)

var skipDirs = map[string]bool{".git": true, "node_modules": true, ".terraform": true}

// NotAssessed is something the scan saw but could not judge.
type NotAssessed struct {
	Path   string
	Line   int
	Reason string
}

// Report is the outcome of one Terraform scan.
type Report struct {
	Results      []result.Result
	NotAssessed  []NotAssessed
	FilesScanned int // .tf files parsed
}

// moduleDir holds the parsed files of one directory, which Terraform treats as
// one module.
type moduleDir struct {
	dir   string // slash path relative to the scan root, "." for the root
	files []parsedFile
}

type parsedFile struct {
	rel  string
	body *hclsyntax.Body
}

// Scan scans root, a directory or a single .tf file. Paths in the report are
// relative to root (to its parent for a single file) and use forward slashes.
func Scan(root string) (*Report, error) {
	rep := &Report{}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	mods := map[string]*moduleDir{}
	add := func(abs, rel string) {
		src, na := readTF(abs, rel)
		if na != nil {
			rep.NotAssessed = append(rep.NotAssessed, *na)
			return
		}
		if src == nil {
			return
		}
		f, diags := hclsyntax.ParseConfig(src, rel, hcl.InitialPos)
		if diags.HasErrors() {
			line := 0
			if len(diags) > 0 && diags[0].Subject != nil {
				line = diags[0].Subject.Start.Line
			}
			rep.NotAssessed = append(rep.NotAssessed, NotAssessed{Path: rel, Line: line, Reason: "not valid Terraform syntax, file skipped"})
			return
		}
		body, ok := f.Body.(*hclsyntax.Body)
		if !ok {
			return
		}
		rep.FilesScanned++
		dir := path.Dir(rel)
		m := mods[dir]
		if m == nil {
			m = &moduleDir{dir: dir}
			mods[dir] = m
		}
		m.files = append(m.files, parsedFile{rel: rel, body: body})
	}

	switch {
	case info.Mode().IsRegular():
		if isTF(info.Name()) || isTFJSON(info.Name()) {
			add(root, filepath.Base(root))
		}
	case info.IsDir() || info.Mode()&fs.ModeSymlink != 0:
		if info.Mode()&fs.ModeSymlink != 0 {
			if root, err = filepath.EvalSymlinks(root); err != nil {
				return nil, err
			}
		}
		seen := 0
		errStop := errors.New("stop")
		werr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			rel, rerr := filepath.Rel(root, p)
			if rerr != nil {
				return nil
			}
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if rel == "." {
					return nil
				}
				if skipDirs[d.Name()] {
					return fs.SkipDir
				}
				if strings.Count(rel, "/")+1 > maxDepth {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil // symlinks, devices, sockets, pipes are never followed
			}
			seen++
			if seen > maxFiles {
				rep.NotAssessed = append(rep.NotAssessed, NotAssessed{Path: rel, Reason: fmt.Sprintf("walk stopped after %d files", maxFiles)})
				return errStop
			}
			if isTF(d.Name()) || isTFJSON(d.Name()) {
				add(p, rel)
			}
			return nil
		})
		if werr != nil && !errors.Is(werr, errStop) {
			return nil, werr
		}
	default:
		return nil, errors.New("tfscan: root is not a regular file or directory")
	}

	dirs := make([]string, 0, len(mods))
	for d := range mods {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		m := mods[d]
		sort.Slice(m.files, func(i, j int) bool { return m.files[i].rel < m.files[j].rel })
		a := &analyzer{mod: m, rep: rep}
		a.run()
	}
	dedupe(rep)
	return rep, nil
}

func isTF(name string) bool     { return strings.HasSuffix(name, ".tf") }
func isTFJSON(name string) bool { return strings.HasSuffix(name, ".tf.json") }

// readTF reads a Terraform file. It returns nil source (and no error) for a
// file that is not read, with a NotAssessed entry when that is worth listing.
func readTF(abs, rel string) ([]byte, *NotAssessed) {
	if isTFJSON(rel) {
		return nil, &NotAssessed{Path: rel, Reason: "Terraform JSON syntax (.tf.json) is not supported yet"}
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, &NotAssessed{Path: rel, Reason: "unreadable"}
	}
	if st.Size() > MaxFileSize {
		return nil, &NotAssessed{Path: rel, Reason: fmt.Sprintf("file is over %d bytes", MaxFileSize)}
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		return nil, &NotAssessed{Path: rel, Reason: "unreadable"}
	}
	return b, nil
}

func dedupe(rep *Report) {
	type key struct {
		file string
		line int
		rule string
	}
	seen := map[key]bool{}
	out := rep.Results[:0]
	for _, r := range rep.Results {
		k := key{r.File, r.Line, r.RuleID}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	rep.Results = out
	result.Sort(rep.Results)
	sort.SliceStable(rep.NotAssessed, func(i, j int) bool {
		a, b := rep.NotAssessed[i], rep.NotAssessed[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Reason < b.Reason
	})
}
