// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Options controls how a scan reads charts and overlays.
type Options struct {
	// Render runs helm template (and, for Kustomize, kustomize build or
	// kubectl kustomize) when the tool is on PATH. Without it, or when the
	// tool fails, the scanner falls back to reading the files itself.
	Render bool
}

// DefaultOptions renders unless PQCSCOPE_INFRA_NO_RENDER is set to a
// non-empty value.
func DefaultOptions() Options {
	return Options{Render: os.Getenv("PQCSCOPE_INFRA_NO_RENDER") == ""}
}

const (
	renderTimeout   = 60 * time.Second
	maxRenderOutput = 16 << 20
)

// limitedBuffer stops collecting after max bytes.
type limitedBuffer struct {
	buf bytes.Buffer
	max int
	cut bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		l.cut = true
		p = p[:max(0, l.max-l.buf.Len())]
	}
	l.buf.Write(p)
	return len(p), nil
}

// runTool runs a renderer with a timeout and bounded output. Its working
// directory is dir.
func runTool(dir, name string, args ...string) ([]byte, error) {
	bin, err := exec.LookPath(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), renderTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	out := &limitedBuffer{max: maxRenderOutput}
	errOut := &limitedBuffer{max: 4096}
	cmd.Stdout, cmd.Stderr = out, errOut
	if err := cmd.Run(); err != nil {
		// The last line is the error; earlier ones are often warnings.
		msg := strings.TrimSpace(errOut.buf.String())
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = strings.TrimSpace(msg[i+1:])
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	if out.cut {
		return nil, errors.New("output larger than 16 MiB")
	}
	return out.buf.Bytes(), nil
}

var sourceLine = regexp.MustCompile("(?m)^# Source: (.+)$")

// renderedDoc is one document of renderer output and the file it came from.
type renderedDoc struct {
	rel string
	src []byte
}

// helmTemplate renders the chart in absDir. Each document is attributed to
// its template path under chartRel, taken from helm's "# Source:" comments.
func helmTemplate(absDir, chartRel string) ([]renderedDoc, error) {
	out, err := runTool(absDir, "helm", "template", "pqcscope", ".")
	if err != nil {
		return nil, err
	}
	var docs []renderedDoc
	for _, part := range splitDocs(out) {
		m := sourceLine.FindSubmatch(part)
		if m == nil {
			continue
		}
		src := strings.TrimSpace(string(m[1]))
		// "<chart name>/templates/x.yaml" or "<chart>/charts/<sub>/templates/x.yaml"
		if i := strings.IndexByte(src, '/'); i >= 0 {
			src = src[i+1:]
		}
		docs = append(docs, renderedDoc{rel: path.Join(chartRel, src), src: part})
	}
	return docs, nil
}

func splitDocs(out []byte) [][]byte {
	var parts [][]byte
	for _, p := range bytes.Split(out, []byte("\n---")) {
		if len(bytes.TrimSpace(p)) > 0 {
			parts = append(parts, p)
		}
	}
	return parts
}

// clearLines zeroes line numbers: a rendered document's lines do not match the
// template's, so findings from it carry the file but no line.
func clearLines(n *yaml.Node) {
	if n == nil {
		return
	}
	n.Line, n.Column = 0, 0
	for _, c := range n.Content {
		clearLines(c)
	}
}

func absChart(root, chartRel string) string {
	return filepath.Join(root, filepath.FromSlash(chartRel))
}
