# Terraform AWS and tls provider rules

`pqcscope-infra scan <path>` reads Terraform (`.tf`, HCL) files and raises post-quantum findings on AWS load balancer listener TLS policies, ACM certificate key algorithms, and the `hashicorp/tls` provider's keys, certificates and requests. Detection is rule-based, with no LLM. It parses with [hashicorp/hcl](https://github.com/hashicorp/hcl) and never runs `terraform`, reads state, or contacts AWS.

Wording: RSA, ECDSA, EdDSA, P-256 and X25519 are **classically secure, with no confirmed classical break, but quantum-vulnerable**. Reports never call them classically broken. The only classically weak case is an RSA key under 2048 bits.

## What is scanned

- Every `*.tf` file under the path, or the one file if the path is a file. `.git`, `.terraform` and `node_modules` are not entered, symlinks and special files are never followed, files over 1 MiB are not read, and the walk stops after 200,000 files or 64 directory levels. Each cut-off is listed under **not assessed**.
- Files in one directory are one Terraform module. Within a module, `var.x` resolves to the variable's **default** (when it is a literal) and `local.x` to the local's value (when it can be evaluated without functions). A default can be overridden by a caller or a `.tfvars` file, so a finding that came from a default says so in its message. `.tfvars` files, `terraform.tfstate` and `-var` flags are not read.
- Anything that cannot be resolved offline (a variable with no default, a function call such as `coalesce(...)`, a `for_each` value, `file(...)`, a module output) is **not assessed**: it is listed in text output and as SARIF `toolExecutionNotifications`, never dropped silently and never guessed.
- Terraform JSON syntax (`*.tf.json`) and files with syntax errors are listed as not assessed.

## Rules

| Rule id | Fires when | Severity |
| --- | --- | --- |
| `aws-lb-listener-ssl-policy-classical` | `aws_lb_listener` / `aws_alb_listener` (or a `listeners` entry of the community ALB module) whose `ssl_policy` is an `ELBSecurityPolicy-*` policy with no ML-KEM group | high |
| `aws-lb-listener-ssl-policy-unset` | `protocol` is `HTTPS` or `TLS` and `ssl_policy` is absent, so the provider default `ELBSecurityPolicy-2016-08` applies | high |
| `aws-lb-listener-ssl-policy-pq` | `ssl_policy` is a policy with hybrid ML-KEM groups | info (inventory) |
| `aws-acm-certificate-key-quantum-vulnerable` | `aws_acm_certificate.key_algorithm` is `RSA_2048`, `RSA_3072`, `RSA_4096`, `EC_prime256v1`, `EC_secp384r1` or `EC_secp521r1` | medium |
| `aws-acm-certificate-key-rsa-below-2048` | `key_algorithm = "RSA_1024"` | high |
| `tls-private-key-quantum-vulnerable` | `tls_private_key` with `algorithm` `RSA`, `ECDSA` or `ED25519` | medium |
| `tls-private-key-rsa-below-2048` | `tls_private_key` with `rsa_bits` under 2048 | high |
| `tls-self-signed-cert-ecdsa-p256-ca` | `tls_self_signed_cert` with `is_ca_certificate = true` whose `private_key_pem` is a `tls_private_key` with `ECDSA` and `P256` | critical |
| `tls-cert-quantum-vulnerable` | any other `tls_self_signed_cert`, and every `tls_cert_request`, whose `private_key_pem` is a classical `tls_private_key` | medium |

Severities follow the plan page's classes: key exchange that leaves recorded traffic open to harvest-now-decrypt-later is **high**; quantum-vulnerable signature keys and certificates are **medium**; classically weak parameters (RSA under 2048) are **high**, as in the certificate rules; already-hybrid configuration is **info**. A self-signed ECDSA P-256 root CA is **critical**, matching the certificate rule `cert-ecdsa-p256-ca` for roots: Chrome intends to stop trusting CA keys that use ECDSA P-256 as of 2027-03-15 ([source](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).

Every rule lists its sources in the SARIF `properties.sources` and in `internal/tfscan/rules.go`.

### AWS load balancer policies

The policy table in `internal/tfscan/policies.go` is copied from the "Key exchange groups by policy" tables of the AWS pages, read on 7 December 2026, and is never extended from a guess:

- Application Load Balancer: <https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html>
- Network Load Balancer: <https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html>

A policy counts as post-quantum when AWS documents an ML-KEM group for it (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, or `MLKEM1024` for the CNSA 2.0 interop policies). A unit test checks that this agrees with AWS's rule that "security policies with PQ in their names offer hybrid post-quantum key exchange". 48 policies are listed. `ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07` is backend-only per AWS, so using it on a listener adds a note.

A name that is not in the table is still classified: PQ if it contains `-PQ-` (AWS's naming convention), otherwise classical, and the message says the name is not in the documented table. A value that is not an `ELBSecurityPolicy-*` name is not assessed.

The recommendation is `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, or `ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09` when the current policy is a FIPS one. AWS recommends both and describes them as backward compatible (clients doing hybrid PQ-TLS, TLS 1.3 only, or TLS 1.2 only keep working). For an RFC 9151 policy on an ALB the recommendation is a CNSA 2.0 interop policy, as AWS documents that path. Hybrid key exchange is TLS 1.3 only: a client that connects with TLS 1.2 uses a classical group.

`ssl_policy` only matters on HTTPS and TLS listeners. A listener with a known `HTTP`, `TCP` or other protocol is skipped; an absent `protocol` is the provider default `HTTP`.

Default behaviour (AWS ALB page and the `aws_lb_listener` registry page): the console default is `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, but the AWS CLI, CloudFormation and the CDK default to `ELBSecurityPolicy-2016-08`, and the provider documents the same default, which is why an unset `ssl_policy` is high.

### The community ALB module

`terraform-aws-modules/alb/aws` builds its `aws_lb_listener` with a function call, so a scan of the module itself lists that listener as not assessed. Its callers pass `listeners = { name = { protocol, ssl_policy, ... } }`. The scan reads that input in any `module` block (the module is often called through a relative path), and reports a literal `ELBSecurityPolicy-*` `ssl_policy` in an entry. An entry with no `ssl_policy` is not reported yet because the module's own default depends on its version.

### ACM

ACM issues and imports only RSA and ECDSA keys ([algorithms](https://docs.aws.amazon.com/acm/latest/userguide/acm-certificate.html#algorithms)), so there is no post-quantum choice to recommend. The finding inventories the key against the NIST IR 8547 timeline (deprecated after 2030, disallowed after 2035). Its fix text points at the load balancer's `ssl_policy`, because hybrid key exchange protects recorded traffic whatever the certificate key is. A resource with no `key_algorithm` (an imported certificate, or the ACM default) is not assessed.

### hashicorp/tls

The `tls` provider generates only RSA, ECDSA and ED25519 keys ([tls_private_key](https://registry.terraform.io/providers/hashicorp/tls/latest/docs/resources/private_key)). `rsa_bits` defaults to 2048 and `ecdsa_curve` to `P224` when unset; the message says so. `tls_self_signed_cert` and `tls_cert_request` do not name an algorithm, so the scan follows `private_key_pem = tls_private_key.<name>.private_key_pem` to the key in the same directory (older provider versions' `key_algorithm` is used as a fallback). A `private_key_pem` from `file(...)` or a variable is not assessed.

## Not implemented yet

- `--format cbom` for Terraform findings (the CLI returns an error rather than an empty CBOM).
- `.tf.json`, `.tfvars` and module-to-module value flow.
- Entries in a `listeners` map with no `ssl_policy`.
- `aws_lb_ssl_negotiation_policy` and classic `aws_elb` listeners, CloudFront, API Gateway domain `security_policy`.
- Certificate validity for `tls_self_signed_cert` (`validity_period_hours` against 2030 and 2035).
- Azure and Google Terraform (week 5).

## Checked against public modules

On 7 December 2026, with this branch:

| Repository (commit) | Result |
| --- | --- |
| `terraform-aws-modules/terraform-aws-alb` (`6c6e48c`) | 2 high: `ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"` in `examples/complete-alb` and `examples/mutual-auth-alb` (via `listeners`); 6 medium for the `tls` keys, certificates and requests in `examples/mutual-auth-alb`. The module's own `aws_lb_listener.this` is not assessed (function call). |
| `terraform-aws-modules/terraform-aws-acm` (`d461daf`) | 0 findings. `aws_acm_certificate.this` has `key_algorithm = var.key_algorithm` with no default, so it is not assessed. |
