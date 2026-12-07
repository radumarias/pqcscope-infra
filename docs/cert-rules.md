# Certificate and key rules

`pqcscope-infra scan <path>` inventories committed certificate and key material and raises post-quantum findings on it. Detection is rule-based, with no LLM, and uses only Go's `crypto/x509` and `encoding/pem` plus a small amount of ASN.1.

Wording: P-256, RSA and the other classical algorithms are **classically secure, with no confirmed classical break, but quantum-vulnerable**. Reports never call them classically broken. The only classically weak case is an RSA key under 2048 bits.

## What is scanned

- Files with these extensions are parsed as PEM, or as DER if there is no PEM marker: `.pem .crt .cer .der .key .pub .crl`. Up to 4 MiB.
- Any other text file up to 1 MiB that contains `-----BEGIN ` is searched for PEM blocks, so material pasted into YAML, Helm values or scripts is found. Leading indentation is ignored. Binary files are skipped.
- OpenSSH public keys (`ssh-rsa`, `ssh-ed25519`, `ecdsa-sha2-nistp*`, `sk-*`) in `.pub` files. The comment field is never read into a report.
- `.git` is skipped. Symlinks are not followed.

Everything seen but not assessed is listed under **not assessed** in text output and as SARIF `toolExecutionNotifications`, never dropped silently:

- Keystores (`.p12 .pfx .jks .jceks .keystore .bks`). They are not opened, and they may hold private keys. This is scaffolded, not implemented.
- Truncated or malformed PEM blocks, unrecognised DER, and files over the size limit, for files with a certificate or key extension. In other text files a lone `-----BEGIN` marker is usually prose or a string literal, so a malformed block there is ignored quietly.

Not inventoried: certificate requests, DH parameters, base64-encoded secrets (for example a Kubernetes `tls.crt` value), and PEM inside JSON strings with `\n` escapes.

## Item kinds

Each item has a kind, and the four kinds are always reported separately.

| Kind | Recorded |
| --- | --- |
| `certificate` | algorithm, key size or curve, subject, issuer, not-after, path, line, CA / self-signed |
| `public-key` | algorithm, key size or curve, path, line |
| `private-key` | algorithm, key size or curve, whether it is passphrase protected, path, line |
| `crl` | issuer, signature algorithm, path, line |

**Private key bytes are never written to a report.** A private key is parsed only far enough to learn its algorithm and size; the decoded bytes are cleared straight after, and the result types have no byte-slice field. A test checks this against every private-key fixture in text and SARIF output.

## CA detection

A certificate counts as a CA when BasicConstraints says `CA=true`, or when it is a self-signed **v1** certificate (the oldest roots have no extensions at all). A self-signed v3 certificate without `CA=true` is treated as a leaf. Self-signed means subject equals issuer and the signature verifies against the certificate's own key.

## Rules

| Rule id | Fires when | Severity |
| --- | --- | --- |
| `cert-ecdsa-p256-ca` | CA certificate with an ECDSA P-256 key | critical if self-signed (a root), otherwise high |
| `cert-not-after-2035` | RSA, ECDSA or EdDSA certificate with not-after in 2036 or later | high |
| `cert-not-after-2030` | same, with not-after in 2031 to 2035 | medium |
| `cert-quantum-vulnerable-leaf` | non-CA certificate with an RSA, ECDSA or EdDSA key | medium |
| `cert-quantum-vulnerable-ca` | CA certificate with a classical key other than P-256 | medium |
| `key-quantum-vulnerable-public` | committed RSA, ECDSA or EdDSA public key | low |
| `key-rsa-below-2048` | RSA key under 2048 bits (certificate, public or private key) | high |
| `key-private-committed` | any private key, including passphrase-protected ones | high |
| `cert-pqc-present` | ML-DSA or ML-KEM certificate or public key | info |

CRLs are inventoried only. The expiry rules do not look at the clock, so output is the same on any day.

### ECDSA P-256 CA certificates

Every `cert-ecdsa-p256-ca` finding carries the note **Chrome stops trusting CA keys using ECDSA P-256 from 2027-03-15** and cites [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/). The post also encourages site operators to move server keys off ECDSA P-256 and to adopt X25519MLKEM768, which is why a P-256 *leaf* gets a softer note under `cert-quantum-vulnerable-leaf`. Roots are critical because the distrust applies to CA keys in the trust store; an intermediate under such a root is high.

### NIST IR 8547 lifetimes

NIST IR 8547 deprecates RSA, ECDSA and EdDSA after 2030 and disallows them after 2035. The lifetime rules flag a certificate whose **not-after** falls past either date, even if the certificate is valid today, because a certificate issued now would outlive the algorithm. "After 2030" means 2031-01-01T00:00:00Z or later, and "after 2035" means 2036-01-01T00:00:00Z or later. Source: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd). One lifetime finding is raised per certificate: the 2035 rule replaces the 2030 one.

### ML-DSA and ML-KEM

ML-DSA and ML-KEM material is recognised by algorithm OID (`crypto/x509` does not parse these keys yet) and reported as `info`. It is never flagged against the NIST dates.

## Output

- **Text**: an inventory, then findings by severity, then **not assessed**, and a `N findings` line.
- **SARIF 2.1.0** (`--format sarif`): one rule per id above, results with a `partialFingerprints` entry that survives line moves, and `security-severity` for GitHub code scanning.
- **CBOM** (`--format cbom`): not implemented yet.

Exit status and `--fail-on` are not wired on this branch.

## Fixtures

`testdata/certs` holds throwaway test keys and certificates, written by `testdata/certs/gen.go`. The ML-DSA and ML-KEM files are synthetic: the right algorithm OID with random key bytes. See `testdata/certs/README.md`. Golden output is in `testdata/golden/certs.txt` and `certs.sarif.json`; refresh it with `go test ./internal/certscan -update`.
