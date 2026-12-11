// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tfscan

import (
	"fmt"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/finding"
	"github.com/radumarias/pqcscope-common/oid"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/result"
)

// state says what evaluating an attribute gave.
type state int

const (
	stAbsent     state = iota // attribute not written (or written as a literal null)
	stOK                      // resolved to a value
	stUnresolved              // written, but not resolvable offline
)

// value is the outcome of evaluating one attribute.
type value struct {
	st      state
	v       cty.Value
	fromRef bool // resolved through a variable default or local
	rng     hcl.Range
}

func (v value) str() (string, bool) {
	if v.st != stOK {
		return "", false
	}
	c, err := convert.Convert(v.v, cty.String)
	if err != nil || c.IsNull() || !c.IsKnown() {
		return "", false
	}
	return c.AsString(), true
}

func (v value) integer() (int, bool) {
	if v.st != stOK {
		return 0, false
	}
	c, err := convert.Convert(v.v, cty.Number)
	if err != nil || c.IsNull() || !c.IsKnown() {
		return 0, false
	}
	n, _ := c.AsBigFloat().Int64()
	return int(n), true
}

func (v value) boolean() (bool, bool) {
	if v.st != stOK {
		return false, false
	}
	c, err := convert.Convert(v.v, cty.Bool)
	if err != nil || c.IsNull() || !c.IsKnown() {
		return false, false
	}
	return c.True(), true
}

// keyInfo is what is known about a tls_private_key resource.
type keyInfo struct {
	family string // RSA, ECDSA, ED25519
	bits   int    // RSA size, 0 when unknown
	curve  string // P224, P256, P384, P521; "" when unknown
}

type analyzer struct {
	mod  *moduleDir
	rep  *Report
	ctx  *hcl.EvalContext
	keys map[string]keyInfo // tls_private_key name -> info
}

func (a *analyzer) run() {
	a.buildContext()
	a.keys = map[string]keyInfo{}
	// Keys first, so certificates and requests can look them up.
	a.eachResource(func(f parsedFile, b *hclsyntax.Block) {
		if b.Labels[0] == "tls_private_key" {
			a.tlsPrivateKey(f, b)
		}
	})
	a.eachResource(func(f parsedFile, b *hclsyntax.Block) {
		switch b.Labels[0] {
		case "aws_lb_listener", "aws_alb_listener":
			a.lbListener(f, b)
		case "aws_acm_certificate":
			a.acmCertificate(f, b)
		case "tls_self_signed_cert", "tls_cert_request":
			a.tlsCert(f, b)
		default:
			a.cloudResource(f, b)
		}
	})
	for _, f := range a.mod.files {
		for _, b := range f.body.Blocks {
			if b.Type == "module" && len(b.Labels) == 1 {
				a.albModule(f, b)
			}
		}
	}
}

func (a *analyzer) eachResource(fn func(parsedFile, *hclsyntax.Block)) {
	for _, f := range a.mod.files {
		for _, b := range f.body.Blocks {
			if b.Type == "resource" && len(b.Labels) == 2 {
				fn(f, b)
			}
		}
	}
}

// buildContext collects variable defaults and locals in this directory so that
// `var.x` and `local.x` references resolve. A variable without a default, or
// whose default is not a literal, stays unresolved. Defaults can be overridden
// by callers, which the messages say.
func (a *analyzer) buildContext() {
	vars := map[string]cty.Value{}
	for _, f := range a.mod.files {
		for _, b := range f.body.Blocks {
			if b.Type != "variable" || len(b.Labels) != 1 {
				continue
			}
			if d, ok := b.Body.Attributes["default"]; ok {
				if v, diags := d.Expr.Value(nil); !diags.HasErrors() && v.IsKnown() && !v.IsNull() {
					vars[b.Labels[0]] = v
				}
			}
		}
	}
	locals := map[string]cty.Value{}
	mk := func() *hcl.EvalContext {
		return &hcl.EvalContext{Variables: map[string]cty.Value{
			"var":   cty.ObjectVal(vars),
			"local": cty.ObjectVal(locals),
		}}
	}
	for pass := 0; pass < 5; pass++ {
		ctx := mk()
		changed := false
		for _, f := range a.mod.files {
			for _, b := range f.body.Blocks {
				if b.Type != "locals" {
					continue
				}
				for name, attr := range b.Body.Attributes {
					if _, done := locals[name]; done {
						continue
					}
					if v, diags := attr.Expr.Value(ctx); !diags.HasErrors() && v.IsKnown() && !v.IsNull() {
						locals[name] = v
						changed = true
					}
				}
			}
		}
		if !changed {
			break
		}
	}
	a.ctx = mk()
}

// attr evaluates attribute name of body.
func (a *analyzer) attr(body *hclsyntax.Body, name string) value {
	at, ok := body.Attributes[name]
	if !ok {
		return value{st: stAbsent}
	}
	return a.eval(at.Expr, at.NameRange)
}

func (a *analyzer) eval(e hclsyntax.Expression, rng hcl.Range) value {
	if l, ok := e.(*hclsyntax.LiteralValueExpr); ok && l.Val.IsNull() {
		return value{st: stAbsent, rng: rng}
	}
	refs := len(e.Variables()) > 0
	v, diags := e.Value(a.ctx)
	if diags.HasErrors() || !v.IsWhollyKnown() || v.IsNull() {
		return value{st: stUnresolved, rng: rng}
	}
	return value{st: stOK, v: v, fromRef: refs, rng: rng}
}

func (a *analyzer) notAssessed(f parsedFile, line int, format string, args ...any) {
	a.rep.NotAssessed = append(a.rep.NotAssessed, NotAssessed{Path: f.rel, Line: line, Reason: fmt.Sprintf(format, args...)})
}

func (a *analyzer) add(f parsedFile, line, col int, ruleID, sev string, v verdict.Verdict, c category.Category,
	algo, primitive, api, oidStr, msg, rec string) {
	r := ruleByID(ruleID)
	if sev == "" {
		sev = r.Severity
	}
	a.rep.Results = append(a.rep.Results, result.Result{
		RuleID: ruleID,
		Finding: finding.Finding{
			File:           f.rel,
			Line:           line,
			Column:         col,
			Algorithm:      algo,
			Primitive:      primitive,
			API:            api,
			OID:            oidStr,
			Verdict:        v,
			Category:       c,
			Severity:       sev,
			Priority:       r.Priority,
			Message:        msg,
			Recommendation: rec,
		},
	})
}

func resName(b *hclsyntax.Block) string { return b.Labels[0] + "." + b.Labels[1] }

// ---- aws_lb_listener ------------------------------------------------------

func isTLSListenerProtocol(p string) bool {
	p = strings.ToUpper(p)
	return p == "HTTPS" || p == "TLS"
}

func (a *analyzer) lbListener(f parsedFile, b *hclsyntax.Block) {
	proto := a.attr(b.Body, "protocol")
	p, protoKnown := proto.str()
	a.listenerPolicy(f, resName(b), "ssl_policy", b.DefRange().Start.Line, a.attr(b.Body, "ssl_policy"), proto, p, protoKnown)
}

// listenerPolicy judges one listener's ssl_policy. defLine is where the
// listener is defined, used when ssl_policy is absent.
func (a *analyzer) listenerPolicy(f parsedFile, who, api string, defLine int, sp, proto value, p string, protoKnown bool) {
	if protoKnown && !isTLSListenerProtocol(p) {
		return // ssl_policy has no effect on this listener
	}
	switch sp.st {
	case stAbsent:
		switch {
		case protoKnown: // HTTPS or TLS with no ssl_policy
			def, _, _ := PolicyFor(DefaultPolicy)
			a.add(f, defLine, 1, RuleLBPolicyUnset, "", verdict.Broken, category.HybridDisabled,
				strings.Join(def.Groups, ", "), "key-agree", who+" ssl_policy", "",
				fmt.Sprintf("%s has protocol %s and sets no ssl_policy, so the provider default %s applies. It offers classical key exchange groups only (%s), which are classically secure but quantum-vulnerable; recorded traffic is exposed to harvest-now-decrypt-later.",
					who, strings.ToUpper(p), DefaultPolicy, strings.Join(def.Groups, ", ")),
				recommendation(def, p))
		case proto.st == stUnresolved:
			a.notAssessed(f, defLine, "%s: protocol is not resolvable, so whether the default ssl_policy applies is not known", who)
		}
	case stUnresolved:
		a.notAssessed(f, sp.rng.Start.Line, "%s: ssl_policy is not a literal or a resolvable variable default or local", who)
	case stOK:
		name, ok := sp.str()
		if !ok || !IsELBPolicyName(name) {
			a.notAssessed(f, sp.rng.Start.Line, "%s: ssl_policy %q is not an ELBSecurityPolicy-* name", who, name)
			return
		}
		pol, known, pq := PolicyFor(name)
		via := ""
		if sp.fromRef {
			via = " (from a variable default or local; callers can override it)"
		}
		line, col := sp.rng.Start.Line, sp.rng.Start.Column
		if pq {
			note := ""
			if !known {
				note = " The name is not in the documented policy table; PQ is taken from AWS's naming convention (\"PQ in the name\")."
			}
			if pol.BackendOnly {
				note += " AWS documents this policy as backend-only: it cannot be selected on a listener."
			}
			a.add(f, line, col, RuleLBPolicyPQ, "", verdict.Acceptable, category.Acceptable,
				"ML-KEM hybrid groups", "key-agree", who+" "+api, "",
				fmt.Sprintf("%s uses %s%s, which offers hybrid ML-KEM key exchange on TLS 1.3 (documented groups: %s).%s",
					who, name, via, strings.Join(pol.Groups, ", "), note), "")
			return
		}
		groups := "classical groups only"
		if known && len(pol.Groups) > 0 {
			groups = "documented groups: " + strings.Join(pol.Groups, ", ")
		}
		note := ""
		if !known {
			note = " The name is not in the documented policy table and has no PQ in it, so it is treated as classical."
		}
		a.add(f, line, col, RuleLBPolicyClassical, "", verdict.Broken, category.HybridDisabled,
			strings.Join(pol.Groups, ", "), "key-agree", who+" "+api, "",
			fmt.Sprintf("%s uses %s%s, which has no post-quantum key exchange (%s). Classical groups are classically secure but quantum-vulnerable; recorded traffic is exposed to harvest-now-decrypt-later.%s",
				who, name, via, groups, note),
			recommendation(pol, p))
	}
}

func recommendation(pol Policy, proto string) string {
	const groups = "which AWS documents as supporting X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 on TLS 1.3"
	const compat = " AWS describes it as backward compatible: clients that only do TLS 1.3 or TLS 1.2 keep working."
	switch pol.Family {
	case "fips":
		return "Set ssl_policy = \"" + RecommendedFIPSPQPolicy + "\", the FIPS policy AWS recommends, " + groups + "." + compat
	case "rfc9151":
		if strings.EqualFold(proto, "TLS") {
			return "Set ssl_policy = \"" + RecommendedPQPolicy + "\" (or \"" + RecommendedFIPSPQPolicy + "\" for FIPS), " + groups + ". Check RFC 9151 requirements before leaving an RFC 9151 policy."
		}
		return "AWS documents CNSA 2.0 interop policies (ML-KEM-1024) as the next step from RFC 9151: set ssl_policy = \"ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07\" or \"ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07\"; validate client compatibility first."
	}
	return "Set ssl_policy = \"" + RecommendedPQPolicy + "\" (or \"" + RecommendedFIPSPQPolicy + "\" for FIPS), " + groups + "." + compat
}

// ---- modules that take a `listeners` map ----------------------------------

// albModule checks the `listeners` input of a module call. The community ALB
// module (terraform-aws-modules/alb/aws, and copies or forks of it, often
// called through a relative path) takes its listeners as a map of objects with
// protocol and ssl_policy keys, and builds its own aws_lb_listener with a
// function call this scan cannot resolve, so the module call is where a
// literal policy shows. The match is on the input's shape, not the module
// source: only an ssl_policy that is a literal ELBSecurityPolicy-* name inside
// a listeners entry is reported.
func (a *analyzer) albModule(f parsedFile, b *hclsyntax.Block) {
	at, ok := b.Body.Attributes["listeners"]
	if !ok {
		return
	}
	obj, ok := at.Expr.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return
	}
	for _, it := range obj.Items {
		keyv, diags := it.KeyExpr.Value(nil)
		if diags.HasErrors() || keyv.IsNull() || !keyv.IsKnown() || keyv.Type() != cty.String {
			continue
		}
		entry, ok := it.ValueExpr.(*hclsyntax.ObjectConsExpr)
		if !ok {
			continue
		}
		attrs := map[string]hclsyntax.Expression{}
		for _, ei := range entry.Items {
			kv, d := ei.KeyExpr.Value(nil)
			if d.HasErrors() || kv.IsNull() || !kv.IsKnown() || kv.Type() != cty.String {
				continue
			}
			attrs[kv.AsString()] = ei.ValueExpr
		}
		pe, ok := attrs["ssl_policy"]
		if !ok {
			continue // module default not assessed, see docs
		}
		rng := pe.Range()
		who := fmt.Sprintf("module.%s listeners[%q]", b.Labels[0], keyv.AsString())
		proto := value{st: stAbsent}
		if pr, ok := attrs["protocol"]; ok {
			proto = a.eval(pr, pr.Range())
		}
		p, protoKnown := proto.str()
		a.listenerPolicy(f, who, "ssl_policy", rng.Start.Line, a.eval(pe, rng), proto, p, protoKnown)
	}
}

// ---- aws_acm_certificate ---------------------------------------------------

type acmAlg struct {
	name  string
	curve string // oid lookup name
	bits  int
}

var acmAlgs = map[string]acmAlg{
	"RSA_1024":      {"RSA-1024", "", 1024},
	"RSA_2048":      {"RSA-2048", "", 2048},
	"RSA_3072":      {"RSA-3072", "", 3072},
	"RSA_4096":      {"RSA-4096", "", 4096},
	"EC_PRIME256V1": {"ECDSA P-256", "P-256", 0},
	"EC_SECP384R1":  {"ECDSA P-384", "P-384", 0},
	"EC_SECP521R1":  {"ECDSA P-521", "P-521", 0},
}

func (a *analyzer) acmCertificate(f parsedFile, b *hclsyntax.Block) {
	ka := a.attr(b.Body, "key_algorithm")
	switch ka.st {
	case stAbsent:
		return // imported certificates and the ACM default are not assessed
	case stUnresolved:
		a.notAssessed(f, ka.rng.Start.Line, "%s: key_algorithm is not a literal or a resolvable variable default or local", resName(b))
		return
	}
	s, _ := ka.str()
	alg, ok := acmAlgs[strings.ToUpper(s)]
	if !ok {
		a.notAssessed(f, ka.rng.Start.Line, "%s: key_algorithm %q is not one of the documented ACM RSA or ECDSA algorithms", resName(b), s)
		return
	}
	o := oid.RSA
	if alg.curve != "" {
		o, _ = oid.Lookup(alg.curve)
	}
	line, col := ka.rng.Start.Line, ka.rng.Start.Column
	who := resName(b)
	if alg.bits > 0 && alg.bits < 2048 {
		a.add(f, line, col, RuleACMKeyWeakRSA, "", verdict.Weak, category.ClassicalWeak, alg.name, "signature", who+" key_algorithm", o,
			fmt.Sprintf("%s uses key_algorithm %s. ACM lists RSA_1024 for imported certificates only, and an RSA key under 2048 bits is classically weak as well as quantum-vulnerable.", who, s),
			"Use a certificate with an ECDSA or RSA 2048+ key today and plan a move to ML-DSA once ACM and clients support it; ACM offers only RSA and ECDSA keys at the moment.")
		return
	}
	msg := fmt.Sprintf("%s uses key_algorithm %s. The key is classically secure but quantum-vulnerable (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035.", who, s)
	if alg.curve == "P-256" {
		msg += " Chrome encourages moving server keys off ECDSA P-256 and adopting X25519MLKEM768 for key exchange."
	}
	a.add(f, line, col, RuleACMKeyQV, "", verdict.Broken, category.QuantumVulnerable, alg.name, "signature", who+" key_algorithm", o, msg,
		"ACM supports only RSA and ECDSA keys, so there is no post-quantum certificate choice yet. Record the key for the 2030/2035 timeline, and make sure the load balancer's ssl_policy offers hybrid ML-KEM key exchange, which protects recorded traffic independent of the certificate key.")
}

// ---- hashicorp/tls ---------------------------------------------------------

func (a *analyzer) tlsPrivateKey(f parsedFile, b *hclsyntax.Block) {
	al := a.attr(b.Body, "algorithm")
	switch al.st {
	case stAbsent:
		return
	case stUnresolved:
		a.notAssessed(f, al.rng.Start.Line, "%s: algorithm is not a literal or a resolvable variable default or local", resName(b))
		return
	}
	s, _ := al.str()
	family := strings.ToUpper(s)
	line, col := al.rng.Start.Line, al.rng.Start.Column
	who := resName(b)
	info := keyInfo{family: family}
	var algo, o string
	switch family {
	case "RSA":
		bits := a.attr(b.Body, "rsa_bits")
		switch bits.st {
		case stAbsent:
			info.bits = 2048 // provider default
		case stOK:
			info.bits, _ = bits.integer()
		}
		algo, o = "RSA", oid.RSA
		if info.bits > 0 {
			algo = fmt.Sprintf("RSA-%d", info.bits)
		}
		if info.bits > 0 && info.bits < 2048 {
			a.keys[b.Labels[1]] = info
			a.add(f, line, col, RuleTLSKeyWeakRSA, "", verdict.Weak, category.ClassicalWeak, algo, "signature", who+" algorithm", o,
				fmt.Sprintf("%s generates an RSA key of %d bits. That is classically weak as well as quantum-vulnerable.", who, info.bits),
				"Use at least 2048 bits today; plan the move to ML-DSA for certificates as TLS stacks and CAs support it.")
			return
		}
	case "ECDSA":
		c := a.attr(b.Body, "ecdsa_curve")
		switch c.st {
		case stAbsent:
			info.curve = "P224" // provider default
		case stOK:
			cs, _ := c.str()
			info.curve = strings.ToUpper(cs)
		}
		algo, o = "ECDSA", ""
		if info.curve != "" {
			algo = "ECDSA " + strings.Replace(info.curve, "P", "P-", 1)
			o, _ = oid.Lookup(strings.Replace(info.curve, "P", "P-", 1))
		}
	case "ED25519":
		algo = "Ed25519"
		o = oid.Ed25519
	default:
		a.notAssessed(f, line, "%s: algorithm %q is not one of the documented RSA, ECDSA or ED25519 values", who, s)
		return
	}
	a.keys[b.Labels[1]] = info
	msg := fmt.Sprintf("%s generates a key with algorithm %s. The key is classically secure but quantum-vulnerable (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035.", who, algo)
	if family == "ECDSA" && b.Body.Attributes["ecdsa_curve"] == nil {
		msg += " ecdsa_curve is unset, so the provider default P224 applies."
	}
	a.add(f, line, col, RuleTLSKeyQV, "", verdict.Broken, category.QuantumVulnerable, algo, "signature", who+" algorithm", o, msg,
		"The tls provider cannot generate post-quantum keys. Keep this for development and test only, issue production certificates from a CA or ACM, and plan ML-DSA once CAs and clients support it.")
}

// tlsCert handles tls_self_signed_cert and tls_cert_request.
func (a *analyzer) tlsCert(f parsedFile, b *hclsyntax.Block) {
	who := resName(b)
	pk, ok := b.Body.Attributes["private_key_pem"]
	if !ok {
		return
	}
	info, found := a.keyFromRef(pk.Expr)
	if !found {
		// Older provider versions took key_algorithm in the resource itself.
		if ka := a.attr(b.Body, "key_algorithm"); ka.st == stOK {
			s, _ := ka.str()
			info, found = keyInfo{family: strings.ToUpper(s)}, true
			if info.family != "RSA" && info.family != "ECDSA" && info.family != "ED25519" {
				found = false
			}
		}
	}
	if !found {
		a.notAssessed(f, pk.NameRange.Start.Line, "%s: private_key_pem is not a tls_private_key in this directory, so its algorithm is not known", who)
		return
	}
	line, col := pk.NameRange.Start.Line, pk.NameRange.Start.Column
	algo := info.family
	o := ""
	switch info.family {
	case "RSA":
		o = oid.RSA
		if info.bits > 0 {
			algo = fmt.Sprintf("RSA-%d", info.bits)
		}
	case "ECDSA":
		if info.curve != "" {
			algo = "ECDSA " + strings.Replace(info.curve, "P", "P-", 1)
			o, _ = oid.Lookup(strings.Replace(info.curve, "P", "P-", 1))
		}
	case "ED25519":
		algo, o = "Ed25519", oid.Ed25519
	}
	if b.Labels[0] == "tls_self_signed_cert" {
		isCA := a.attr(b.Body, "is_ca_certificate")
		if ca, _ := isCA.boolean(); ca && info.family == "ECDSA" && info.curve == "P256" {
			a.add(f, line, col, RuleTLSCertP256CA, "", verdict.Broken, category.QuantumVulnerable, algo, "signature", who+" private_key_pem", o,
				fmt.Sprintf("%s is a self-signed root CA (is_ca_certificate = true) with an ECDSA P-256 key. Chrome intends to stop trusting CA keys that use ECDSA P-256 (secp256r1) as of 2027-03-15. P-256 is classically secure, not broken, but quantum-vulnerable.", who),
				"Do not use an ECDSA P-256 CA key. Use a P-384 or RSA 3072+ CA key now, and plan the move to ML-DSA when your PKI supports it. Remember the key sits in Terraform state.")
			return
		}
	}
	kind := "certificate"
	if b.Labels[0] == "tls_cert_request" {
		kind = "certificate request"
	}
	a.add(f, line, col, RuleTLSCertQV, "", verdict.Broken, category.QuantumVulnerable, algo, "signature", who+" private_key_pem", o,
		fmt.Sprintf("%s is a %s bound to a key with algorithm %s. The key is classically secure but quantum-vulnerable (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035.", who, kind, algo),
		"The tls provider cannot produce post-quantum keys. Use these resources for development and test only, and plan ML-DSA once CAs and clients support it.")
}

// keyFromRef resolves a reference like tls_private_key.name.private_key_pem.
func (a *analyzer) keyFromRef(e hclsyntax.Expression) (keyInfo, bool) {
	for _, tr := range e.Variables() {
		if tr.RootName() != "tls_private_key" || len(tr) < 2 {
			continue
		}
		if at, ok := tr[1].(hcl.TraverseAttr); ok {
			if info, ok := a.keys[at.Name]; ok {
				return info, true
			}
		}
	}
	return keyInfo{}, false
}
