// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/scan"
)

// maxDocsPerFile bounds the YAML documents read from one file.
const maxDocsPerFile = 2000

// NotAssessed is something the scan saw but could not judge.
type NotAssessed struct {
	Path   string
	Line   int
	Reason string
}

// Report is the outcome of one Kubernetes, Helm and cert-manager scan.
type Report struct {
	Results      []result.Result
	NotAssessed  []NotAssessed
	FilesScanned int // YAML files that held at least one Kubernetes object or Helm values
}

// object is one Kubernetes object read from a YAML document.
type object struct {
	file       string
	apiVersion string
	kind       string
	name       string
	namespace  string
	node       *yaml.Node // the document's root mapping
	line       int
	rendered   bool // from kustomize output
}

type yamlFile struct {
	abs, rel string
}

// Scan scans root, a directory or a single YAML file. Paths in the report are
// relative to root (to its parent for a single file) and use forward slashes.
func Scan(root string) (*Report, error) { return ScanWith(root, DefaultOptions()) }

// ScanWith is Scan with explicit options.
func ScanWith(root string, opts Options) (*Report, error) {
	rep := &Report{}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	var files []yamlFile
	charts := map[string]bool{} // chart directories (holding Chart.yaml), slash paths
	switch {
	case info.Mode().IsRegular():
		if isYAML(info.Name()) {
			files = append(files, yamlFile{abs: root, rel: filepath.Base(root)})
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
				if scan.SkipDir(d.Name()) || strings.Count(rel, "/")+1 > scan.MaxDepth {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			seen++
			if seen > scan.MaxFiles {
				rep.NotAssessed = append(rep.NotAssessed, NotAssessed{Path: rel, Reason: fmt.Sprintf("walk stopped after %d files", scan.MaxFiles)})
				return errStop
			}
			if d.Name() == "Chart.yaml" {
				charts[path.Dir(rel)] = true
			}
			if isYAML(d.Name()) {
				files = append(files, yamlFile{abs: p, rel: rel})
			}
			return nil
		})
		if werr != nil && !errors.Is(werr, errStop) {
			return nil, werr
		}
	default:
		return nil, errors.New("k8sscan: root is not a regular file or directory")
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })

	values := map[string]*yaml.Node{} // chart dir -> values.yaml root
	for c := range charts {
		for _, f := range files {
			if f.rel == path.Join(c, "values.yaml") {
				if src, na := readBounded(f.abs, f.rel); na == nil && src != nil {
					var n yaml.Node
					if yaml.Unmarshal(src, &n) == nil && len(n.Content) > 0 {
						values[c] = n.Content[0]
					}
				}
			}
		}
	}

	a := &analyzer{rep: rep, issuers: map[string]object{}, secrets: map[string]object{}}

	// Charts helm can render are read from helm template output; their
	// templates are then not read again with the light values filling.
	rendered := map[string]bool{}
	if opts.Render && info.IsDir() {
		for _, c := range sortedKeys(charts) {
			if inRenderedChart(c, rendered) {
				continue // a subchart of a chart helm already rendered
			}
			docs, err := helmTemplate(absChart(root, c), c)
			if err != nil {
				if !errors.Is(err, exec.ErrNotFound) {
					rep.NotAssessed = append(rep.NotAssessed, NotAssessed{Path: path.Join(c, "Chart.yaml"),
						Reason: "helm template failed (" + err.Error() + "), so the templates were read with the built-in values filling"})
				}
				continue
			}
			rendered[c] = true
			counted := map[string]bool{}
			for _, d := range docs {
				objs, _, _ := a.parseFile(d.rel, d.src, true, false)
				for i := range objs {
					clearLines(objs[i].node)
					objs[i].line = 0
				}
				if len(objs) > 0 && !counted[d.rel] {
					counted[d.rel] = true
					rep.FilesScanned++
				}
				a.objects = append(a.objects, objs...)
			}
		}
	}

	for _, f := range files {
		if isKustomization(f.rel) {
			a.kustomization(root, f, opts, info.IsDir())
		}
		if c, ok := chartOf(f.rel, charts); ok && inRenderedChart(c, rendered) {
			continue
		}
		src, na := readBounded(f.abs, f.rel)
		if na != nil {
			rep.NotAssessed = append(rep.NotAssessed, *na)
			continue
		}
		if src == nil {
			continue
		}
		chart, isTemplate := chartOf(f.rel, charts)
		if isTemplate {
			src = render(src, values[chart])
		}
		objs, valuesDoc, ok := a.parseFile(f.rel, src, isTemplate, isValuesFile(f.rel))
		if !ok {
			continue
		}
		if len(objs) > 0 || valuesDoc != nil {
			rep.FilesScanned++
		}
		a.objects = append(a.objects, objs...)
		if valuesDoc != nil {
			a.values = append(a.values, valuesSrc{file: f.rel, node: valuesDoc})
		}
	}
	a.run()
	a.dropRenderedDuplicates()
	dedupe(rep)
	return rep, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// inRenderedChart reports whether chart c is, or sits inside, a rendered chart.
func inRenderedChart(c string, rendered map[string]bool) bool {
	for r := range rendered {
		if c == r || r == "." || strings.HasPrefix(c, r+"/") {
			return true
		}
	}
	return false
}

func isYAML(name string) bool {
	return strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")
}

func isValuesFile(rel string) bool {
	b := path.Base(rel)
	return b == "values.yaml" || b == "values.yml" || (strings.HasPrefix(b, "values-") && isYAML(b))
}

// chartOf returns the nearest chart directory of rel and whether rel is one of
// its templates.
func chartOf(rel string, charts map[string]bool) (string, bool) {
	best := ""
	found := false
	for c := range charts {
		prefix := c + "/templates/"
		if c == "." {
			prefix = "templates/"
		}
		if strings.HasPrefix(rel, prefix) && len(c) >= len(best) {
			best, found = c, true
		}
	}
	return best, found
}

func readBounded(abs, rel string) ([]byte, *NotAssessed) {
	f, err := os.Open(abs)
	if err != nil {
		return nil, &NotAssessed{Path: rel, Reason: "unreadable"}
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, scan.MaxFileSize+1))
	if err != nil {
		return nil, &NotAssessed{Path: rel, Reason: "unreadable"}
	}
	if len(b) > scan.MaxFileSize {
		return nil, &NotAssessed{Path: rel, Reason: fmt.Sprintf("larger than %d bytes, skipped", scan.MaxFileSize)}
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return nil, nil // binary
	}
	return b, nil
}

// parseFile splits a file into YAML documents. It returns the Kubernetes
// objects, and the document itself when the file is Helm values. ok is false
// when the file is not YAML the scanner understands.
func (a *analyzer) parseFile(rel string, src []byte, isTemplate, isValues bool) ([]object, *yaml.Node, bool) {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var objs []object
	var valuesDoc *yaml.Node
	for i := 0; i < maxDocsPerFile; i++ {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// Only report YAML that looks like Kubernetes or Helm; other
			// broken YAML is not this scanner's business.
			if isTemplate || bytes.Contains(src, []byte("apiVersion:")) {
				reason := "not valid YAML, file skipped"
				if isTemplate {
					reason = "Helm template could not be read without rendering it with helm, file skipped"
				}
				a.rep.NotAssessed = append(a.rep.NotAssessed, NotAssessed{Path: rel, Reason: reason})
			}
			return objs, valuesDoc, len(objs) > 0
		}
		if len(n.Content) == 0 || n.Content[0].Kind != yaml.MappingNode {
			continue
		}
		doc := n.Content[0]
		kind := scalar(get(doc, "kind"))
		apiVersion := scalar(get(doc, "apiVersion"))
		if kind == "" || apiVersion == "" {
			if isValues && i == 0 {
				valuesDoc = doc
			}
			continue
		}
		objs = append(objs, object{
			file:       rel,
			apiVersion: apiVersion,
			kind:       kind,
			name:       scalar(get(doc, "metadata", "name")),
			namespace:  scalar(get(doc, "metadata", "namespace")),
			node:       doc,
			line:       doc.Line,
		})
	}
	return objs, valuesDoc, true
}

// get walks mapping keys.
func get(n *yaml.Node, keys ...string) *yaml.Node {
	for _, k := range keys {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == k {
				next = n.Content[i+1]
				break
			}
		}
		n = next
	}
	return n
}

// keyNode returns the key node for k in mapping n, for its line number.
func keyNode(n *yaml.Node, k string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == k {
			return n.Content[i]
		}
	}
	return nil
}

func scalar(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

func lineOf(n *yaml.Node, fallback int) int {
	if n == nil {
		return fallback
	}
	return n.Line
}

// dedupe drops identical findings, which an if/else in a Helm template can
// produce when both branches are read.
func dedupe(rep *Report) {
	seen := map[string]bool{}
	out := rep.Results[:0]
	for _, r := range rep.Results {
		k := fmt.Sprintf("%s|%s|%d|%s", r.RuleID, r.File, r.Line, r.Message)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	rep.Results = out
	result.Sort(rep.Results)
	sort.SliceStable(rep.NotAssessed, func(i, j int) bool {
		x, y := rep.NotAssessed[i], rep.NotAssessed[j]
		if x.Path != y.Path {
			return x.Path < y.Path
		}
		return x.Line < y.Line
	})
}
