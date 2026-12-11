# pqcscope-infra

**Status: pre-alpha.** `scan` detects configs that turn off hybrid post-quantum key exchange in two places so far: nginx `ssl_ecdh_curve` and OpenSSH `KexAlgorithms` (see [docs/hybrid-kex-rules.md](docs/hybrid-kex-rules.md)). It also inventories committed certificates and keys and flags ECDSA P-256 CA certificates ahead of Chrome's 15 March 2027 cutoff (see [docs/cert-rules.md](docs/cert-rules.md)), and scans Terraform for AWS load balancer TLS policies, ACM key algorithms and the `hashicorp/tls` provider (see [docs/terraform-aws-rules.md](docs/terraform-aws-rules.md)), and reads Kubernetes manifests, Helm charts and cert-manager resources for TLS Secrets, ingress-nginx TLS settings and cert-manager private keys (see [docs/kubernetes-rules.md](docs/kubernetes-rules.md)). It writes a text report, SARIF 2.1.0 or a CycloneDX 1.7 CBOM. Markdown and every other surface are not implemented yet, so a clean scan does not mean a repo is clean. Do not use this in production CI.

pqcscope-infra is the infrastructure sibling of [pqcscope](https://github.com/radumarias/pqcscope). It inventories quantum-vulnerable cryptography in DevOps artefacts: Terraform, Ansible, Helm, Kubernetes manifests, Nginx/HAProxy and other reverse-proxy configs, VPN/IPsec and SSH settings, and committed certificates and keys. It does not scan application source, and it does not probe live endpoints.

It is a single static Go binary and an official GitHub Action. Detection is rule-based static analysis with no LLM in the scan path. One scan emits a CycloneDX 1.7 CBOM (an OID on every algorithm component that has one), SARIF 2.1.0, or a plain-text report.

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
| Terraform | AWS load-balancer TLS policies, ACM and `tls_private_key`; Azure Key Vault keys and certificates, Cloud KMS keys and CA Service CAs ([Azure and Google rules](docs/terraform-azure-google-rules.md)) |
| Ansible | Playbook, role and inventory variables for TLS groups and SSH key exchange, and tasks that write nginx, sshd, HAProxy or Apache directives ([server rules](docs/server-rules.md)) |
| Reverse proxies | Nginx, HAProxy, Envoy, Apache httpd and Caddy: classical-only curve lists and TLS 1.3 ceilings (see [server rules](docs/server-rules.md)) |
| Kubernetes / Helm | Ingress TLS, cert-manager issuers, committed `kubernetes.io/tls` secrets, chart values and templates |
| Certificates and keys | PEM, DER, and similar committed material (algorithm, curve or size, not-after). Private-key bytes are never written into reports |
| VPN / IPsec | strongSwan, libreswan, OpenVPN, WireGuard (with the documented protocol caveats; see [VPN and database rules](docs/vpn-database-rules.md)) |
| Databases | PostgreSQL, MySQL/MariaDB, Redis/Valkey and MongoDB TLS group and protocol settings |
| SSH | `sshd_config` / `ssh_config` `KexAlgorithms`, host key algorithms, and committed host keys |

Out of scope: application source (that is [pqcscope](https://github.com/radumarias/pqcscope)), applying changes to a cluster, and invented vendor APIs. Live TLS or SSH probing is opt-in and post-v0.1: the separate `probe` command runs only against targets you list or confirm, never by default, and `scan` itself never connects anywhere (see [I1](docs/probe.md)).

Also post-v0.1: group-list ratings and stack pinning ([I2](docs/ratings.md)) and offline pcap reading of TLS and SSH handshakes, which connects to nothing ([I4](docs/pcap.md)). `scan --emit-targets FILE` writes probe-target candidates from nginx and sshd configs for review ([I1](docs/probe.md)).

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

`scan` walks a directory (or one file), reports nginx `ssl_ecdh_curve` and OpenSSH `KexAlgorithms` settings that omit or remove a hybrid post-quantum key exchange, reports committed certificate and key material (`cert-ecdsa-p256-ca` and the other rules in [docs/cert-rules.md](docs/cert-rules.md)), reports quantum-vulnerable TLS settings in Terraform (`.tf`; see [Terraform AWS and tls provider rules](docs/terraform-aws-rules.md)), reports Kubernetes TLS Secrets, ingress-nginx, Gateway API, Istio and Traefik TLS settings and cert-manager private keys in YAML manifests, Helm charts and Kustomize overlays (see [Kubernetes, Helm and cert-manager rules](docs/kubernetes-rules.md)), and exits 0. With `--fail-on high` it exits 2 when a finding is at or above that severity. `--format cbom` writes a CycloneDX 1.7 CBOM covering the nginx, sshd, Terraform, Kubernetes and certificate findings plus the certificate and key inventory (see [docs/cert-rules.md](docs/cert-rules.md#output)). The text summary counts config files and certificate/key files separately, so a tree with only certificates does not read "0 files analyzed".

```bash
pqcscope-infra scan .
pqcscope-infra scan . --format sarif --output pqcscope-infra.sarif
pqcscope-infra scan . --fail-on high
pqcscope-infra version
```

| Flag | Description |
| --- | --- |
| `--format` | `text` (default), `sarif` or `cbom` (CycloneDX 1.7 JSON) |
| `--output` | Write the report to this file instead of stdout |
| `--no-render` | Do not run `helm template`, `kustomize build` or `kubectl kustomize`; read charts and overlays with the built-in parser. Also `PQCSCOPE_INFRA_NO_RENDER=1` |
| `--fail-on` | Exit 2 if any finding is at or above this severity (`info`, `low`, `medium`, `high`, `critical`); the report is still written |

Anything the Terraform scan could not judge (a variable with no default, a function call, a `.tf.json` file) is listed under **Not assessed** in text output and as SARIF `toolExecutionNotifications`.

### Terraform findings

| Rule | Severity |
| --- | --- |
| `aws_lb_listener` / `aws_alb_listener` `ssl_policy` with no post-quantum group (`aws-lb-listener-ssl-policy-classical`) or unset on an HTTPS/TLS listener (`...-unset`, provider default `ELBSecurityPolicy-2016-08`) | high |
| documented PQ policy such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (`...-pq`) | info |
| `aws_acm_certificate.key_algorithm` RSA or EC (`aws-acm-certificate-key-quantum-vulnerable`); `RSA_1024` is high | medium |
| `tls_private_key` RSA, ECDSA or ED25519; `tls_self_signed_cert` and `tls_cert_request` on such a key | medium (RSA under 2048 bits: high) |
| `tls_self_signed_cert` root CA on an ECDSA P-256 key | critical |

The AWS policy table is copied from the AWS documentation and every rule records its sources; see the rules page for the details and for what is not implemented.

Certificates are also checked for expiry (expired: low, within 30 days: info) relative to the scan time; set `PQCSCOPE_INFRA_NOW` (RFC 3339) for a reproducible report.

Planned later: Markdown in the format list, matching [pqcscope](https://github.com/radumarias/pqcscope).

The walk is bounded, and the certificate scan uses the same limits as the config scan: files over 1 MiB, binary files, symlinks and special files are skipped, `.git`, `node_modules` and `.terraform` are not entered, and the walk stops at 200,000 files or 64 directory levels. Scanning this repository reports its own `testdata/` fixtures on purpose.

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: radumarias/pqcscope-infra@v0.1.0
    with:
      path: .
      format: sarif            # text, sarif or cbom
      output: pqcscope-infra.sarif
      fail-on: ""              # info, low, medium, high or critical; empty never fails
      no-render: "false"       # "true" skips helm template / kustomize build
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: pqcscope-infra.sarif
```

The Action builds the CLI from the pinned tag with Go. Inputs are validated and passed through the environment, never interpolated into a shell. Pin a tag or a commit SHA.

## Six-week plan

Plan of record to the first public tag, starting in the week of 7 December 2026 (Europe/Bucharest). Precision target: 90% on the labelled fixture set.

1. **Week 1 — engine, shared types, nginx, SSH, certs.** CLI, fixtures for nginx `ssl_ecdh_curve`, sshd `KexAlgorithms`, and PEM certs/keys. Markdown, SARIF, and a schema-valid CycloneDX 1.7 CBOM.
2. **Week 2 — Terraform AWS and the tls provider (started).** `aws_lb_listener.ssl_policy`, ACM, `tls_private_key`, `tls_self_signed_cert` and `tls_cert_request` are implemented in text, SARIF and CBOM output; the rest of the list in [the rules page](docs/terraform-aws-rules.md#not-implemented-yet) is not. Recommend documented PQ policies such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`.
3. **Week 3 — Kubernetes, Helm, cert-manager (started).** Ingress TLS, committed TLS secrets, cert-manager Certificate and Issuer are implemented, with Helm templates read without Helm (see [the rules page](docs/kubernetes-rules.md)). `helm template` is used when Helm is on PATH.
4. **Week 4 — HAProxy, Apache, Caddy, Envoy, Ansible (done).** Directive-aware rules and playbooks that emit those configs; see [the rules page](docs/server-rules.md).
5. **Week 5 — VPN, WireGuard note, databases, Azure and Google Terraform (done).** See [VPN and database rules](docs/vpn-database-rules.md) and [Azure and Google rules](docs/terraform-azure-google-rules.md). Flag unverified vendor APIs as research; do not invent snippets.
6. **Week 6 — precision, Action, docs, v0.1 tag (done: v0.1.0, see [CHANGELOG](CHANGELOG.md) and [precision triage](docs/precision.md)).** Triage false positives, publish the GitHub Action, tag v0.1. Do not slip application-source rules into this tag.

## Develop

```bash
git clone https://github.com/radumarias/pqcscope-infra.git
cd pqcscope-infra
go test ./...
go run ./cmd/pqcscope-infra scan . --format text
```

Shared finding types come from [pqcscope-common](https://github.com/radumarias/pqcscope-common). Changes to the finding struct, verdicts, categories, or OID table land there first.
