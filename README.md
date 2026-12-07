# pqcscope-infra

**Status: pre-alpha.** The `scan` command scans Terraform for AWS load balancer TLS policies, ACM key algorithms and the `hashicorp/tls` provider, and writes text or SARIF. Every other surface is not implemented yet, and `--format cbom` is not implemented for Terraform findings. Do not use this in production CI.

pqcscope-infra is the infrastructure sibling of [pqcscope](https://github.com/radumarias/pqcscope). It inventories quantum-vulnerable cryptography in DevOps artefacts: Terraform, Ansible, Helm, Kubernetes manifests, Nginx/HAProxy and other reverse-proxy configs, VPN/IPsec and SSH settings, and committed certificates and keys. It does not scan application source, and it does not probe live endpoints.

It is a single static Go binary and an official GitHub Action (stub, wiring comes in week 6). Detection is rule-based static analysis with no LLM in the scan path. One scan will emit a CycloneDX 1.7 CBOM with an OID on every algorithm component (not implemented yet for Terraform findings), SARIF 2.1.0, and a plain-text report.

Licensed under Apache-2.0. The module path is `github.com/radumarias/pqcscope-infra`. It targets Go 1.24 or later.

## pqcscope family

Both scanners import [pqcscope-common](https://github.com/radumarias/pqcscope-common) for finding structs, verdicts, categories, and OID mappings.

```mermaid
flowchart LR
  src["Application source"] --> code["pqcscope"]
  iac["IaC and configs"] --> infra["pqcscope-infra"]
  code --> common["pqcscope-common"]
  infra --> common
```

- [pqcscope](https://github.com/radumarias/pqcscope) — rule-based scanner for quantum-vulnerable cryptography in application source (Java, Python, Go, Node/TypeScript, Rust).
- [pqcscope-infra](https://github.com/radumarias/pqcscope-infra) — this scanner: Terraform, Ansible, Nginx/HAProxy, Kubernetes/Helm, certificates, and VPN/IPsec/SSH configs.
- [pqcscope-common](https://github.com/radumarias/pqcscope-common) — shared Go detection library imported by both scanners.

## How findings are framed

P-256 (`secp256r1` / `prime256v1`) and X25519 are classically secure, with no confirmed classical break, but quantum-vulnerable (Shor). NIST IR 8547 (final 27 October 2026) deprecates them after 2030 and disallows them after 2035. They must be flagged for migration to hybrid X25519MLKEM768 or ML-KEM, and signatures toward ML-DSA — never labelled acceptable, and never called classically broken.

ECDSA P-256 certificate authority keys are the most urgent of those findings: Chrome intends, as of 15 March 2027, to stop trusting CA keys that use ECDSA P-256. Committed certificates and CA keys that use this curve should carry that date.

A configuration that leaves out or turns off hybrid post-quantum key exchange (for example a classical-only nginx `ssl_ecdh_curve` list, OpenSSL `Groups`, or SSH `KexAlgorithms`) is a high-severity, harvest-now-decrypt-later finding. SHA-1 signatures and TLS 1.0/1.1 are classically weak and belong in a different class.

## Scope (planned v0.1)

| Surface | What will be parsed |
| --- | --- |
| Terraform | AWS load-balancer TLS policies, ACM and the `tls` provider (implemented, see [rules](docs/terraform-aws-rules.md)); Azure and Google TLS settings once attribute names are verified |
| Ansible | Playbooks, roles, and templates that write nginx, sshd, certificates, or keys |
| Reverse proxies | Nginx, HAProxy, and later Envoy, Apache httpd, and Caddy — especially classical-only curve lists |
| Kubernetes / Helm | Ingress TLS, cert-manager issuers, committed `kubernetes.io/tls` secrets, chart values and templates |
| Certificates and keys | PEM, DER, and similar committed material (algorithm, curve or size, not-after). Private-key bytes are never written into reports |
| VPN / IPsec | strongSwan, libreswan, OpenVPN, WireGuard (with the documented protocol caveats) |
| SSH | `sshd_config` / `ssh_config` `KexAlgorithms`, host key algorithms, and committed host keys |

Out of scope: live TLS or SSH probing, application source (that is [pqcscope](https://github.com/radumarias/pqcscope)), applying changes to a cluster, and invented vendor APIs.

## Install

A first release has not been tagged yet. From a machine with Go 1.24 or later:

```bash
go install github.com/radumarias/pqcscope-infra/cmd/pqcscope-infra@main
```

Or build from a checkout:

```bash
git clone https://github.com/radumarias/pqcscope-infra.git
cd pqcscope-infra
go build -o pqcscope-infra ./cmd/pqcscope-infra
```

## Usage

`scan` takes a path (a directory or one file) and reads the surfaces that are implemented. Today that is Terraform (`.tf`); see [Terraform AWS and tls provider rules](docs/terraform-aws-rules.md).

```bash
pqcscope-infra scan .
pqcscope-infra scan . --format sarif --output pqcscope-infra.sarif
pqcscope-infra scan . --fail-on high   # exit 2 on a high or critical finding
pqcscope-infra version
```

| Flag | Description |
| --- | --- |
| `--format` | `text` or `sarif` (default `text`). `cbom` is accepted by the plan but not implemented for Terraform findings yet: it exits 1 with an error. |
| `--output` | Write the report to this file instead of stdout |
| `--fail-on` | Exit with status 2 if any finding is at or above this severity (`info`, `low`, `medium`, `high`, `critical`) |

Anything the scan could not judge (a variable with no default, a function call, a `.tf.json` file) is listed under **Not assessed** in text output and as SARIF `toolExecutionNotifications`.

### Terraform findings

| Rule | Severity |
| --- | --- |
| `aws_lb_listener` / `aws_alb_listener` `ssl_policy` with no post-quantum group (`aws-lb-listener-ssl-policy-classical`) or unset on an HTTPS/TLS listener (`...-unset`, provider default `ELBSecurityPolicy-2016-08`) | high |
| documented PQ policy such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (`...-pq`) | info |
| `aws_acm_certificate.key_algorithm` RSA or EC (`aws-acm-certificate-key-quantum-vulnerable`); `RSA_1024` is high | medium |
| `tls_private_key` RSA, ECDSA or ED25519; `tls_self_signed_cert` and `tls_cert_request` on such a key | medium (RSA under 2048 bits: high) |
| `tls_self_signed_cert` root CA on an ECDSA P-256 key | critical |

The AWS policy table is copied from the AWS documentation and every rule records its sources; see the rules page for the details and for what is not implemented.

## Six-week plan

Plan of record to the first public tag, starting in the week of 7 December 2026 (Europe/Bucharest). Precision target: 90% on the labelled fixture set.

1. **Week 1 — engine, shared types, nginx, SSH, certs.** CLI, fixtures for nginx `ssl_ecdh_curve`, sshd `KexAlgorithms`, and PEM certs/keys. Markdown, SARIF, and a schema-valid CycloneDX 1.7 CBOM.
2. **Week 2 — Terraform AWS and the tls provider (started).** `aws_lb_listener.ssl_policy`, ACM, `tls_private_key`, `tls_self_signed_cert` and `tls_cert_request` are implemented with text and SARIF; CBOM output and the rest of the list in [the rules page](docs/terraform-aws-rules.md#not-implemented-yet) are not. Recommends documented PQ policies such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`.
3. **Week 3 — Kubernetes, Helm, cert-manager.** Ingress TLS, committed TLS secrets, cert-manager Certificate and Issuer. `helm template` when Helm is on PATH.
4. **Week 4 — HAProxy, Apache, Caddy, Envoy, Ansible.** Directive-aware rules and playbooks that emit those configs.
5. **Week 5 — VPN, WireGuard note, databases, Azure and Google Terraform.** Flag unverified vendor APIs as research; do not invent snippets.
6. **Week 6 — precision, Action, docs, v0.1 tag.** Triage false positives, publish the GitHub Action, tag v0.1. Do not slip application-source rules into this tag.

## Develop

```bash
git clone https://github.com/radumarias/pqcscope-infra.git
cd pqcscope-infra
go test ./...
go run ./cmd/pqcscope-infra scan . --format text
```

Shared finding types come from [pqcscope-common](https://github.com/radumarias/pqcscope-common). Changes to the finding struct, verdicts, categories, or OID table land there first.
