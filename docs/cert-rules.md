# Certificate and key rules

`pqcscope-infra scan <path>` inventories committed certificate and key material and raises post-quantum findings on it. Detection is rule-based, with no LLM, and uses only Go's `crypto/x509` and `encoding/pem` plus a small amount of ASN.1.

Wording: P-256, RSA and the other classical algorithms are **classically secure, with no confirmed classical break, but quantum-vulnerable**. Reports never call them classically broken. The only classically weak case is an RSA key under 2048 bits.

## What is scanned

- Files with these extensions are parsed as PEM, or as DER if there is no PEM marker: `.pem .crt .cer .der .key .pub .crl .ca-bundle`. A PEM file may hold many certificates (a CA bundle); each block is read on its own and reported with the 1-based line of its `-----BEGIN` line.
- Any other text file that contains `-----BEGIN ` is searched for PEM blocks, so material pasted into YAML, Helm values or scripts is found. Leading indentation is ignored. Binary files are skipped.
- OpenSSH public keys (`ssh-rsa`, `ssh-ed25519`, `ecdsa-sha2-nistp*`, `sk-*`) in `.pub` files. The comment field is never read into a report.
- The walk uses the same limits as the nginx and sshd scan: files over 1 MiB are not read, the walk stops after 200,000 files and does not go deeper than 64 directory levels, `.git`, `node_modules` and `.terraform` are not entered, and symlinks and special files are never followed. At most 2,000 PEM blocks are read from one file. Each cut-off is listed under **not assessed**.

Everything seen but not assessed is listed under **not assessed** in text output and as SARIF `toolExecutionNotifications`, never dropped silently:

- Keystores (`.p12 .pfx .jks .jceks .keystore .bks`). They are not opened, and they may hold private keys. This is scaffolded, not implemented.
- Truncated or malformed PEM blocks (reported with the line of their BEGIN marker, and the blocks after them are still read), unrecognised DER, and files over the size limit, for files with a certificate or key extension. In other text files a lone `-----BEGIN` marker is usually prose or a string literal, so a malformed block there is ignored quietly.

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

Every `cert-ecdsa-p256-ca` finding carries the note **Chrome intends to stop trusting CA keys using ECDSA P-256 (secp256r1) as of 2027-03-15**, which follows the Chrome Security Team's wording ("As of March 15, 2027, Chrome intends to stop trusting Certification Authority (CA) keys using ECDSA P-256 (secp256r1)"), and cites [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/). The post also encourages site operators to move server keys off ECDSA P-256 and to adopt X25519MLKEM768, which is why a P-256 *leaf* gets a softer note under `cert-quantum-vulnerable-leaf`. Roots are critical because the distrust applies to CA keys in the trust store; an intermediate under such a root is high.

The rule looks at **CA certificates only**. A P-256 leaf is not flagged by `cert-ecdsa-p256-ca`; it gets `cert-quantum-vulnerable-leaf`. A P-384 or RSA CA gets `cert-quantum-vulnerable-ca`. Private keys and public keys are never assessed by this rule, so a committed P-256 CA *private key* is reported as `key-private-committed` and the matching CA certificate (if committed) as `cert-ecdsa-p256-ca`. Certificates are only read from the files; the chain a website serves is not fetched, since `pqcscope-infra` does not probe live endpoints.

### NIST IR 8547 lifetimes

NIST IR 8547 deprecates RSA, ECDSA and EdDSA after 2030 and disallows them after 2035. The lifetime rules flag a certificate whose **not-after** falls past either date, even if the certificate is valid today, because a certificate issued now would outlive the algorithm. "After 2030" means 2031-01-01T00:00:00Z or later, and "after 2035" means 2036-01-01T00:00:00Z or later. Source: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd). One lifetime finding is raised per certificate: the 2035 rule replaces the 2030 one.

### ML-DSA and ML-KEM

ML-DSA and ML-KEM material is recognised by algorithm OID (`crypto/x509` does not parse these keys yet) and reported as `info`. It is never flagged against the NIST dates.

## Output

Certificate findings use the same result type as the nginx and sshd findings, so one `scan` reports them together and one `--fail-on` gate covers both (a self-signed P-256 root is critical, so `--fail-on critical` exits 2).

- **Text**: the findings in file and line order (the same lines as the config findings), then the certificate and key inventory and **not assessed**. The summary counts files per detector: `N config files and K certificate/key files analyzed` (a plain `N files analyzed` when no certificate or key file was read).
- **SARIF 2.1.0** (`--format sarif`): one rule table for every detector, results with a `partialFingerprints` entry that survives line moves, `security-severity` for GitHub code scanning, the algorithm OID in the result properties (`1.2.840.10045.3.1.7` for P-256), and not-assessed material as `toolExecutionNotifications`.
- **CBOM** (`--format cbom`): a CycloneDX 1.7 JSON document, written by `internal/report/cbom` and validated against the official 1.7 schema in the tests. It follows the main pqcscope writer (random `urn:uuid` serial, `metadata.tools`, `crypto-N-<rule>` bom-refs for config findings, `pqcscope:*` properties, the OID on the algorithm component) and adds what a certificate needs:
  - a **certificate** component (`cryptoProperties.assetType: certificate`) with `certificateProperties`: `subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `certificateFormat: X.509`, `certificateFileExtension`, `serialNumber`, a SHA-256 `fingerprint`, and the `basicConstraints` extension in `certificateExtensions`;
  - `relatedCryptographicAssets` linking the certificate to its subject public key and its signature algorithm. CycloneDX 1.7 deprecates `signatureAlgorithmRef`, `subjectPublicKeyRef` and `certificateExtension`, so they are not written;
  - the subject public key and every committed key as a **related-crypto-material** component (`publicKey` or `privateKey`, with the size). Private key bytes are never read into the report;
  - shared **algorithm** components with the OID and `nistQuantumSecurityLevel`: `ECDSA P-256` (`1.2.840.10045.3.1.7`, curve `secg/secp256r1`) and `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`) are level 0, as are RSA, ECDSA, EdDSA, ECDH and DSA; ML-DSA and ML-KEM carry their NIST category;
  - `evidence.occurrences` with the file path (relative to the scan root) and line on every asset, and `dependencies` from each certificate and key to its algorithms;
  - the rule ids, highest severity, verdict and category as `pqcscope:*` properties. Not-assessed files and CRLs are listed in `metadata.properties`.

  A config finding with no OID (a removed hybrid group has a protocol name, not an OID) is still written, with `oid` omitted, where the main writer would refuse it.

```
$ pqcscope-infra scan ./repo --fail-on critical
pki/root.crt:1: CRITICAL [cert-ecdsa-p256-ca] ECDSA P-256 self-signed root CA certificate (subject CN=...). Chrome intends to stop trusting CA keys using ECDSA P-256 (secp256r1) as of 2027-03-15. P-256 is classically secure, quantum-vulnerable.
```

## Fixtures

`testdata/certs` holds throwaway test keys and certificates, written by `testdata/certs/gen.go`. The ML-DSA and ML-KEM files are synthetic: the right algorithm OID with random key bytes. See `testdata/certs/README.md`. Golden output is in `testdata/golden/certs.txt`, `certs.sarif.json` and `certs-and-config.cdx.json` (refresh the CBOM with `UPDATE_GOLDEN=1 go test ./internal/report/cbom`; `testdata/schemas` holds the vendored CycloneDX 1.7 schema used to validate it). Refresh the text and SARIF goldens with `go test ./internal/certscan -update`. The P-256 CA tests in `internal/certscan/p256ca_test.go` generate their keys and certificates at run time, so nothing for them is committed.


## Expiry

| Rule | Severity | What it flags |
| --- | --- | --- |
| `cert-expired` | low | The not-after date has passed |
| `cert-expiring-soon` | info | The not-after date is within 30 days of the scan |

These apply to every certificate, post-quantum ones included. They cover certificate files and the certificates in Kubernetes TLS Secrets, Kustomize `secretGenerator` files and BackendTLSPolicy CA bundles, together with `cert-not-after-2030` and `cert-not-after-2035` for classical keys. They sit at low and info because expiry is an operational fact, not a quantum one. The NIST IR 8547 not-after rules keep their existing medium and high severities. The clock is the scan's time. Set `PQCSCOPE_INFRA_NOW=2026-12-11T00:00:00Z` (RFC 3339) to pin it for a reproducible report, which is what the tests do.
