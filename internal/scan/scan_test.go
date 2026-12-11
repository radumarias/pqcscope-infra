// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope-infra/internal/result"
)

const testdata = "../../testdata"

// expectedFromFixtures reads "# FLAG: <rule-id>" labels in the fixture tree.
// A label marks the directive on the next line. The result maps
// "path:line" to the rule id.
func expectedFromFixtures(t *testing.T) map[string]string {
	t.Helper()
	want := map[string]string{}
	err := filepath.WalkDir(testdata, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(testdata, p)
		rel = filepath.ToSlash(rel)
		for i, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if rest, ok := strings.CutPrefix(strings.Replace(line, "// FLAG:", "# FLAG:", 1), "# FLAG:"); ok {
				want[fmt.Sprintf("%s:%d", rel, i+2)] = strings.TrimSpace(rest)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return want
}

// TestFixturePrecisionAndRecall scans the labelled fixture tree and requires
// the findings to equal the labels: an unlabelled finding is a false positive
// and a missing one a false negative. The spec's bar is 90% precision; the
// fixtures are held to 100%.
func TestFixturePrecisionAndRecall(t *testing.T) {
	want := expectedFromFixtures(t)
	if len(want) < 19 {
		t.Fatalf("only %d labels found: fixture tree not read?", len(want))
	}
	got, stats, err := Scan(testdata)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]string{}
	for _, r := range got {
		have[fmt.Sprintf("%s:%d", r.File, r.Line)] = r.RuleID
	}
	var tp, fp, fn int
	for k, rule := range have {
		if want[k] == rule {
			tp++
		} else {
			fp++
			t.Errorf("false positive: %s %s", k, rule)
		}
	}
	for k, rule := range want {
		if have[k] != rule {
			fn++
			t.Errorf("false negative: %s %s", k, rule)
		}
	}
	t.Logf("fixture labels=%d findings=%d tp=%d fp=%d fn=%d files analyzed=%d", len(want), len(got), tp, fp, fn, stats.FilesAnalyzed)
	if fp != 0 || fn != 0 {
		t.Fatal("fixture labels and findings differ")
	}
}

func TestScanOrderIsStable(t *testing.T) {
	a, _, err := Scan(testdata)
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := Scan(testdata)
	if len(a) != len(b) {
		t.Fatal("length differs between runs")
	}
	for i := range a {
		if a[i].File != b[i].File || a[i].Line != b[i].Line || a[i].RuleID != b[i].RuleID {
			t.Fatalf("order differs at %d", i)
		}
		if i > 0 && (a[i-1].File > a[i].File || (a[i-1].File == a[i].File && a[i-1].Line > a[i].Line)) {
			t.Fatalf("results not sorted by file and line at %d", i)
		}
	}
}

func TestScanSingleFile(t *testing.T) {
	rs, stats, err := Scan(filepath.Join(testdata, "nginx", "crlf.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].File != "crlf.conf" || stats.FilesAnalyzed != 1 {
		t.Fatalf("results=%+v stats=%+v", rs, stats)
	}
}

func TestScanMissingRoot(t *testing.T) {
	if _, _, err := Scan(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("expected error")
	}
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

const bad = "ssl_ecdh_curve prime256v1;\n"

func TestOversizedFileIsSkipped(t *testing.T) {
	dir := t.TempDir()
	big := append([]byte(strings.Repeat("# pad\n", MaxFileSize/6+10)), bad...)
	write(t, filepath.Join(dir, "nginx.conf"), big)
	write(t, filepath.Join(dir, "ok.conf"), []byte(bad))
	rs, stats, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].File != "ok.conf" || stats.TooLarge != 1 {
		t.Fatalf("results=%+v stats=%+v", rs, stats)
	}
}

func TestBinaryFileIsSkipped(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a.conf"), append([]byte("\x00\x01\x02"), bad...))
	rs, stats, _ := Scan(dir)
	if len(rs) != 0 || stats.Binary != 1 {
		t.Fatalf("results=%+v stats=%+v", rs, stats)
	}
}

func TestSymlinksAreNotFollowed(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	write(t, filepath.Join(outside, "evil.conf"), []byte(bad))
	if err := os.Symlink(outside, filepath.Join(dir, "linkdir")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "evil.conf"), filepath.Join(dir, "link.conf")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	rs, _, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 0 {
		t.Fatalf("followed a symlink: %+v", rs)
	}
}

func TestDepthLimit(t *testing.T) {
	old := maxDepth
	maxDepth = 5
	defer func() { maxDepth = old }()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a", "b", "c", "ok.conf"), []byte(bad))
	deep := filepath.Join(dir, "1", "2", "3", "4", "5", "6", "7")
	write(t, filepath.Join(deep, "deep.conf"), []byte(bad))
	rs, stats, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].File != "a/b/c/ok.conf" || stats.TooDeep != 1 {
		t.Fatalf("results=%+v stats=%+v", rs, stats)
	}
}

func TestFileLimit(t *testing.T) {
	old := maxFiles
	maxFiles = 3
	defer func() { maxFiles = old }()
	dir := t.TempDir()
	for i := 0; i < 10; i++ {
		write(t, filepath.Join(dir, fmt.Sprintf("f%d.txt", i)), []byte("x"))
	}
	_, stats, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !stats.Truncated || stats.FilesSeen != 3 {
		t.Fatalf("stats=%+v", stats)
	}
}

func TestSkippedDirectories(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, ".git", "x.conf"), []byte(bad))
	write(t, filepath.Join(dir, "node_modules", "p", "x.conf"), []byte(bad))
	write(t, filepath.Join(dir, ".terraform", "x.conf"), []byte(bad))
	rs, _, _ := Scan(dir)
	if len(rs) != 0 {
		t.Fatalf("scanned a skipped directory: %+v", rs)
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]fileKind{
		"nginx.conf":                         kindNginx,
		"etc/nginx/conf.d/default.conf":      kindNginx,
		"etc/nginx/sites-enabled/default":    kindNginx,
		"deploy/site.conf.j2":                kindNginx,
		"templates/nginx.conf.tpl":           kindNginx,
		"Nginx.Conf":                         kindNginx,
		"sshd_config":                        kindSSH,
		"etc/ssh/sshd_config.d/50-kex.conf":  kindSSH,
		"home/.ssh/ssh_config":               kindSSH,
		"roles/ssh/templates/sshd_config.j2": kindSSH,
		"etc/ssh/ssh_config.d/10.conf":       kindSSH,
		"main.go":                            none,
		"README.md":                          none,
		"data/default":                       none,
		"etc/ssh/moduli":                     none,
	}
	for rel, want := range cases {
		if got := classify(rel); got != want {
			t.Errorf("classify(%q) = %d, want %d", rel, got, want)
		}
	}
}

func TestSeverityHelpers(t *testing.T) {
	rs := []result.Result{{}}
	rs[0].Severity = "high"
	if !result.AtOrAbove(rs, "high") || !result.AtOrAbove(rs, "low") || result.AtOrAbove(rs, "critical") || result.AtOrAbove(rs, "bogus") {
		t.Fatal("AtOrAbove wrong")
	}
}

// Files inside a Helm chart (a directory tree holding Chart.yaml) are Helm
// templates, not nginx configs, even when their names look like nginx
// configs. Outside a chart the same file is still scanned.
func TestHelmChartFilesSkippedByNginx(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "chart", "Chart.yaml"), []byte("apiVersion: v2\nname: demo\nversion: 0.1.0\n"))
	write(t, filepath.Join(dir, "chart", "templates", "_helpers.tpl"), []byte(bad))
	write(t, filepath.Join(dir, "chart", "templates", "nginx.conf.tpl"), []byte(bad))
	write(t, filepath.Join(dir, "chart", "files", "deep", "site.conf"), []byte(bad))
	write(t, filepath.Join(dir, "plain", "nginx.conf.tpl"), []byte(bad))
	rs, stats, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if stats.HelmSkipped != 3 {
		t.Errorf("HelmSkipped = %d, want 3 (stats %+v)", stats.HelmSkipped, stats)
	}
	if len(rs) == 0 {
		t.Fatal("the file outside the chart was not scanned")
	}
	for _, r := range rs {
		if strings.HasPrefix(r.File, "chart/") {
			t.Errorf("finding inside a Helm chart: %+v", r)
		}
	}
	// Scanning the chart directory itself skips its templates too.
	rs, stats, _ = Scan(filepath.Join(dir, "chart"))
	if len(rs) != 0 || stats.HelmSkipped != 3 {
		t.Errorf("chart root: %d results, stats %+v", len(rs), stats)
	}
}
