// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"errors"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func isKustomization(rel string) bool {
	b := path.Base(rel)
	return b == "kustomization.yaml" || b == "kustomization.yml"
}

// kustomizeBuild renders the overlay in absDir with kustomize, or with kubectl
// kustomize when kustomize is missing.
func kustomizeBuild(absDir string) ([]byte, error) {
	out, err := runTool(absDir, "kustomize", "build", ".")
	if errors.Is(err, exec.ErrNotFound) {
		out, err = runTool(absDir, "kubectl", "kustomize", ".")
	}
	return out, err
}

// kustomizeRendered adds the objects of a rendered overlay, attributed to its
// kustomization file with no line. Their findings are later dropped when the
// same object already has the same finding from a file in the tree.
func (a *analyzer) kustomizeRendered(rel string, out []byte) {
	for _, d := range splitDocs(out) {
		objs, _, _ := a.parseFile(rel, d, false, false)
		for i := range objs {
			clearLines(objs[i].node)
			objs[i].line = 0
			objs[i].rendered = true
		}
		a.objects = append(a.objects, objs...)
	}
}

// kustomizeFallback reads a kustomization without kustomize: generators that
// make TLS Secrets or ingress-nginx ConfigMaps and inline strategic-merge
// patches are scanned; remote resources, JSON 6902 patches and helmCharts are
// listed as not assessed. Local resource and patch files are scanned as files
// of the tree anyway.
func (a *analyzer) kustomizeFallback(absDir, rel string, k *yaml.Node) {
	dir := path.Dir(rel)
	for _, r := range seq(get(k, "resources")) {
		v := r.Value
		if strings.Contains(v, "://") || strings.HasPrefix(v, "github.com/") || strings.Contains(v, "?ref=") {
			a.notAssessed(rel, r.Line, "remote kustomize resource %s is not fetched", v)
		} else if p := path.Join(dir, v); p == ".." || strings.HasPrefix(p, "../") {
			a.notAssessed(rel, r.Line, "kustomize resource %s is outside the scanned tree", v)
		}
	}
	for _, g := range seq(get(k, "secretGenerator")) {
		if scalar(get(g, "type")) != "kubernetes.io/tls" {
			continue
		}
		name := scalar(get(g, "name"))
		for _, f := range seq(get(g, "files")) {
			key, file, ok := strings.Cut(f.Value, "=")
			if !ok {
				key, file = path.Base(f.Value), f.Value
			}
			if key != "tls.crt" {
				continue // the key file itself is reported by the certificate inventory
			}
			p := path.Join(dir, file)
			if p == ".." || strings.HasPrefix(p, "../") {
				a.notAssessed(rel, f.Line, "secretGenerator %s: %s is outside the scanned tree", name, file)
				continue
			}
			b, err := os.ReadFile(filepath.Join(absDir, filepath.FromSlash(file)))
			if err != nil {
				a.notAssessed(rel, f.Line, "secretGenerator %s: %s is not readable", name, file)
				continue
			}
			n := mapNode("apiVersion", "v1", "kind", "Secret", "type", "kubernetes.io/tls")
			n.Content = append(n.Content, scalarNode("metadata"), mapNode("name", name), scalarNode("stringData"), mapNode("tls.crt", string(b)))
			setLines(n, f.Line)
			a.objects = append(a.objects, object{file: rel, apiVersion: "v1", kind: "Secret", name: name + " (secretGenerator)", node: n, line: f.Line})
		}
	}
	for _, g := range seq(get(k, "configMapGenerator")) {
		name := scalar(get(g, "name"))
		data := mapNode()
		for _, l := range seq(get(g, "literals")) {
			if key, val, ok := strings.Cut(l.Value, "="); ok {
				kn, vn := scalarNode(key), scalarNode(strings.Trim(val, "\"'"))
				kn.Line, vn.Line = l.Line, l.Line
				data.Content = append(data.Content, kn, vn)
			}
		}
		o := object{file: rel, apiVersion: "v1", kind: "ConfigMap", name: name, line: g.Line}
		o.node = mapNode("apiVersion", "v1", "kind", "ConfigMap")
		o.node.Content = append(o.node.Content, scalarNode("metadata"), mapNode("name", name), scalarNode("data"), data)
		if isIngressNginxConfigMap(o) {
			a.objects = append(a.objects, o)
		}
	}
	for _, key := range []string{"patches", "patchesStrategicMerge"} {
		for _, p := range seq(get(k, key)) {
			text := p.Value
			if p.Kind == yaml.MappingNode {
				if get(p, "path") != nil {
					continue // a patch file in the tree, scanned as a file
				}
				text = scalar(get(p, "patch"))
			}
			if !strings.Contains(text, "\n") {
				continue // a file name
			}
			if strings.HasPrefix(strings.TrimSpace(text), "- op:") || strings.HasPrefix(strings.TrimSpace(text), "[") {
				a.notAssessed(rel, p.Line, "JSON 6902 patch is not applied without kustomize")
				continue
			}
			objs, _, _ := a.parseFile(rel, []byte(text), false, false)
			for i := range objs {
				setLines(objs[i].node, p.Line)
				objs[i].line = p.Line
			}
			a.objects = append(a.objects, objs...)
		}
	}
	if n := keyNode(k, "patchesJson6902"); n != nil {
		a.notAssessed(rel, n.Line, "patchesJson6902 is not applied without kustomize")
	}
	if n := keyNode(k, "helmCharts"); n != nil {
		a.notAssessed(rel, n.Line, "helmCharts in a kustomization are not inflated without kustomize --enable-helm")
	}
}

func scalarNode(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
}

func mapNode(kv ...string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(kv); i += 2 {
		n.Content = append(n.Content, scalarNode(kv[i]), scalarNode(kv[i+1]))
	}
	return n
}

func setLines(n *yaml.Node, line int) {
	if n == nil {
		return
	}
	n.Line = line
	for _, c := range n.Content {
		setLines(c, line)
	}
}

// dropRenderedDuplicates removes findings from kustomize-rendered objects that
// another source already reported for the same object.
func (a *analyzer) dropRenderedDuplicates() {
	key := func(i int) string {
		r := a.rep.Results[i]
		return r.RuleID + "|" + a.meta[i].id + "|" + r.Algorithm + "|" + r.Severity
	}
	seen := map[string]bool{}
	for i := range a.rep.Results {
		if !a.meta[i].rendered {
			seen[key(i)] = true
		}
	}
	out := a.rep.Results[:0]
	for i, r := range a.rep.Results {
		if a.meta[i].rendered {
			k := key(i)
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		out = append(out, r)
	}
	a.rep.Results = out
}

// kustomization renders an overlay when allowed and possible, and otherwise
// reads it with kustomizeFallback.
func (a *analyzer) kustomization(root string, f yamlFile, opts Options, isDir bool) {
	src, na := readBounded(f.abs, f.rel)
	if na != nil || src == nil {
		return
	}
	if opts.Render && isDir {
		out, err := kustomizeBuild(filepath.Dir(f.abs))
		if err == nil {
			a.kustomizeRendered(f.rel, out)
			return
		}
		if !errors.Is(err, exec.ErrNotFound) {
			a.notAssessed(f.rel, 0, "kustomize build failed (%s), so the kustomization was read with the built-in parser", err.Error())
		}
	}
	var n yaml.Node
	if yaml.Unmarshal(src, &n) != nil || len(n.Content) == 0 {
		return
	}
	a.kustomizeFallback(filepath.Dir(f.abs), f.rel, n.Content[0])
}
