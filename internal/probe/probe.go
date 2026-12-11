// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package probe performs the live TLS and SSH checks of roadmap item I1.
//
// It contacts only the targets it is handed. The CLI builds that list from
// explicit --target flags or the confirmed entries of a reviewed targets
// file; nothing in this package discovers, expands or guesses targets.
// Probes run one at a time with a per-connection timeout.
package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/finding"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/pcap"
	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/targets"
)

// Ratings.
const (
	Classical   = "classical"
	PQOffered   = "pq-offered"
	PQPreferred = "pq-preferred"
	PQRequired  = "pq-required"
	Failed      = "error"
)

// Result is the outcome of probing one target.
type Result struct {
	Target  targets.Target `json:"target"`
	Rating  string         `json:"rating"`
	Version string         `json:"version,omitempty"` // TLS version of the mixed handshake
	Group   string         `json:"group,omitempty"`   // TLS group of the mixed handshake, or the SSH kex a PQ-first client gets
	// TLS: whether each of the three handshakes completed.
	PQOnly    bool     `json:"pqOnly,omitempty"`
	Classic   bool     `json:"classicalOnly,omitempty"`
	Mixed     bool     `json:"mixed,omitempty"`
	ServerKex []string `json:"serverKex,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// Options configure a probe run.
type Options struct {
	Timeout time.Duration // per connection; default 10s
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (o Options) dial(ctx context.Context, addr string) (net.Conn, error) {
	if o.Dial != nil {
		return o.Dial(ctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

func (o Options) timeout() time.Duration {
	if o.Timeout <= 0 {
		return 10 * time.Second
	}
	return o.Timeout
}

// Run probes each target in order.
func Run(ctx context.Context, ts []targets.Target, o Options) []Result {
	out := make([]Result, 0, len(ts))
	for _, t := range ts {
		if err := targets.Validate(t); err != nil || !t.Confirmed {
			out = append(out, Result{Target: t, Rating: Failed, Error: "not a confirmed single target"})
			continue
		}
		switch t.Protocol {
		case "tls":
			out = append(out, TLS(ctx, t, o))
		case "ssh":
			out = append(out, SSH(ctx, t, o))
		}
	}
	return out
}

var (
	pqGroups        = []tls.CurveID{tls.X25519MLKEM768}
	classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
)

// recorder keeps the bytes each direction carried.
type recorder struct {
	net.Conn
	mu     sync.Mutex
	in     bytes.Buffer
	out    bytes.Buffer
	budget int
}

func (r *recorder) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.mu.Lock()
	if r.in.Len() < r.budget {
		r.in.Write(p[:n])
	}
	r.mu.Unlock()
	return n, err
}

func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	if r.out.Len() < r.budget {
		r.out.Write(p)
	}
	r.mu.Unlock()
	return r.Conn.Write(p)
}

type attempt struct {
	ok      bool
	version string
	group   string
	err     error
}

func (o Options) handshake(ctx context.Context, t targets.Target, groups []tls.CurveID, min uint16) attempt {
	ctx, cancel := context.WithTimeout(ctx, o.timeout())
	defer cancel()
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	c, err := o.dial(ctx, addr)
	if err != nil {
		return attempt{err: err}
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	rec := &recorder{Conn: c, budget: 256 << 10}
	name := t.SNI
	if name == "" && net.ParseIP(t.Host) == nil {
		name = t.Host
	}
	cfg := &tls.Config{
		ServerName: name,
		// The probe rates the key exchange only. Certificate validation is
		// out of scope and would make self-signed or internal endpoints
		// unprobeable, so it is skipped; no application data is sent.
		InsecureSkipVerify: true, //nolint:gosec // key-exchange probe, see above
		CurvePreferences:   groups,
		MinVersion:         min,
	}
	tc := tls.Client(rec, cfg)
	herr := tc.HandshakeContext(ctx)
	rec.mu.Lock()
	h, _ := pcap.Streams(bytes.Clone(rec.out.Bytes()), bytes.Clone(rec.in.Bytes()))
	rec.mu.Unlock()
	if herr != nil {
		return attempt{err: herr}
	}
	return attempt{ok: true, version: h.Version, group: h.Group}
}

// TLS runs three handshakes against t: hybrid only, classical only, and both
// (hybrid first), and rates the endpoint.
func TLS(ctx context.Context, t targets.Target, o Options) Result {
	r := Result{Target: t}
	pq := o.handshake(ctx, t, pqGroups, tls.VersionTLS13)
	cl := o.handshake(ctx, t, classicalGroups, tls.VersionTLS12)
	mx := o.handshake(ctx, t, append(slices.Clone(pqGroups), classicalGroups...), tls.VersionTLS12)
	r.PQOnly, r.Classic, r.Mixed = pq.ok, cl.ok, mx.ok
	r.Version, r.Group = mx.version, mx.group
	mixedPQ := mx.ok && mx.version == "TLS 1.3" && pcap.PQGroup(mx.group)
	switch {
	case mixedPQ && cl.ok:
		r.Rating = PQPreferred
	case mixedPQ || (pq.ok && !cl.ok):
		r.Rating = PQRequired
	case pq.ok:
		r.Rating = PQOffered
	case mx.ok || cl.ok:
		r.Rating = Classical
	default:
		r.Rating = Failed
		r.Error = firstErr(mx.err, cl.err, pq.err)
	}
	return r
}

func firstErr(errs ...error) string {
	for _, e := range errs {
		if e != nil {
			return e.Error()
		}
	}
	return "handshake failed"
}

// clientKex is the order a PQ-capable OpenSSH client offers.
var clientKex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
	"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
	"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}

// SSH sends an identification line, reads the server's identification and
// KEXINIT, and disconnects without sending a KEXINIT of its own.
func SSH(ctx context.Context, t targets.Target, o Options) Result {
	r := Result{Target: t}
	ctx, cancel := context.WithTimeout(ctx, o.timeout())
	defer cancel()
	c, err := o.dial(ctx, net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		r.Rating, r.Error = Failed, err.Error()
		return r
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := io.WriteString(c, "SSH-2.0-pqcscope_infra_probe\r\n"); err != nil {
		r.Rating, r.Error = Failed, err.Error()
		return r
	}
	var buf []byte
	tmp := make([]byte, 4096)
	for len(buf) < 64<<10 {
		if kex := pcap.KexInit(buf); kex != nil {
			r.ServerKex = kex
			break
		}
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			if kex := pcap.KexInit(buf); kex != nil {
				r.ServerKex = kex
				break
			}
			r.Rating, r.Error = Failed, "no KEXINIT from server: "+err.Error()
			return r
		}
	}
	if r.ServerKex == nil {
		r.Rating, r.Error = Failed, "no KEXINIT from server"
		return r
	}
	for _, ck := range clientKex {
		if slices.Contains(r.ServerKex, ck) {
			r.Group = ck
			break
		}
	}
	switch {
	case r.Group != "" && pcap.PQKex(r.Group) && pcap.PQKex(r.ServerKex[0]):
		r.Rating = PQPreferred
	case r.Group != "" && pcap.PQKex(r.Group):
		r.Rating = PQOffered
	default:
		r.Rating = Classical
	}
	return r
}

// Findings converts results to findings. File is the target URL and Line 0.
func Findings(rs []Result) []result.Result {
	var out []result.Result
	for _, r := range rs {
		var rule, algo, msg string
		switch {
		case r.Target.Protocol == "tls" && r.Rating == Classical:
			rule, algo = rules.ProbeTLSClassical, orDefault(r.Group, "ECDHE")
			msg = fmt.Sprintf("%s: a hybrid-only handshake failed; with hybrid and classical groups offered it negotiated %s %s", r.Target, r.Version, algo)
		case r.Target.Protocol == "tls" && r.Rating == PQOffered:
			rule, algo = rules.ProbeTLSNotPreferred, orDefault(r.Group, "ECDHE")
			msg = fmt.Sprintf("%s: supports X25519MLKEM768 but picked %s when offered both", r.Target, algo)
		case r.Target.Protocol == "ssh" && r.Rating == Classical:
			rule, algo = rules.ProbeSSHClassical, orDefault(r.Group, "classical")
			msg = fmt.Sprintf("%s: server KEXINIT offers no post-quantum key exchange (%s)", r.Target, strings.Join(r.ServerKex, ","))
		default:
			continue
		}
		ru, _ := rules.ByID(rule)
		out = append(out, result.Result{RuleID: rule, Finding: finding.Finding{
			File: r.Target.String(), Algorithm: algo, Primitive: "key-agree", API: "live probe",
			Verdict: verdict.Broken, Category: category.HybridDisabled,
			Severity: ru.Severity, Priority: ru.Priority, Message: msg,
			Recommendation: "Enable X25519MLKEM768 (TLS) or mlkem768x25519-sha256 / sntrup761x25519-sha512 (SSH) on the endpoint and prefer it; see docs/probe.md.",
		}})
	}
	return out
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// ErrNoTargets is returned when a probe is asked to run with nothing to do.
var ErrNoTargets = errors.New("no targets: pass --target tls://host:port or --targets with confirmed entries; nothing is probed by default")
