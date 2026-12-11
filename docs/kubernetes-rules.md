# Kubernetes, Helm and cert-manager rules

Week 3 of the plan. The `internal/k8sscan` package reads `.yaml` and `.yml` files in the scanned tree. It reports findings with the same text, SARIF and CycloneDX 1.7 CBOM writers as the other detectors, and the same `--fail-on` gate applies.

## Rules

| Rule | Severity | What it flags |
| --- | --- | --- |
| `k8s-tls-secret-cert-quantum-vulnerable` | medium | A `kubernetes.io/tls` Secret whose `tls.crt` (base64 `data` or `stringData`) is a certificate with an RSA, ECDSA or EdDSA key |
| `k8s-tls-secret-ecdsa-p256-ca` | critical (self-signed root), high (other CA) | `tls.crt` is a CA certificate with an ECDSA P-256 key, ahead of Chrome's 15 March 2027 distrust of P-256 CA keys |
| `cert-expired`, `cert-expiring-soon`, `cert-not-after-2030`, `cert-not-after-2035` | low, info, medium, high | The certificate inventory's validity rules, applied to `tls.crt` (see [cert-rules.md](cert-rules.md#expiry)) |
| `k8s-tls-secret-private-key-committed` | high | `tls.key` holds a PEM private key. The key bytes are never written to a report |
| `ingress-nginx-ssl-ecdh-curve-classical-only` | high | `ssl-ecdh-curve` in the ingress-nginx controller ConfigMap or in Helm `controller.config` names no ML-KEM hybrid group, or removes one. The ingress-nginx default is `auto` |
| `ingress-nginx-ssl-protocols-no-tls13` | high | `ssl-protocols` without `TLSv1.3`. Hybrid ML-KEM groups exist for TLS 1.3 only. The default is `TLSv1.2 TLSv1.3` |
| `ingress-nginx-ssl-ciphers-static-rsa` | medium | `ssl-ciphers` (ConfigMap or the `nginx.ingress.kubernetes.io/ssl-ciphers` annotation) lists only static RSA key exchange ciphers |
| `cert-manager-certificate-key-quantum-vulnerable` | medium | A cert-manager `Certificate` `spec.privateKey` that is RSA, ECDSA or Ed25519, including the default (RSA 2048) when `privateKey` is unset. The same rule covers the Certificate that cert-manager's ingress-shim creates for an Ingress with a `cert-manager.io/issuer` or `cert-manager.io/cluster-issuer` annotation, using `cert-manager.io/private-key-algorithm` and `private-key-size` |
| `cert-manager-ca-ecdsa-p256` | critical (issuerRef is a `selfSigned` Issuer or ClusterIssuer in the tree), high (otherwise) | A `Certificate` with `isCA: true` and an ECDSA 256-bit key, which is also the ECDSA default |

cert-manager cannot issue post-quantum keys yet: its `privateKey.algorithm` allows only `RSA`, `ECDSA` and `Ed25519`. RSA defaults to 2048 bits and ECDSA to 256. So these findings inventory keys for the NIST IR 8547 timeline (deprecated after 2030, disallowed after 2035) rather than point at a drop-in fix. RSA, ECDSA and EdDSA are classically secure, not broken.

Every rule records its sources in `internal/k8sscan/rules.go`, and they appear in SARIF help text:

- Kubernetes TLS Secrets: https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets
- ingress-nginx ConfigMap: https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/
- ingress-nginx annotations: https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/annotations/#ssl-ciphers
- cert-manager private key API: https://cert-manager.io/docs/reference/api-docs/#cert-manager.io/v1.CertificatePrivateKey
- cert-manager ingress annotations: https://cert-manager.io/docs/usage/ingress/#supported-annotations
- Hybrid ML-KEM for TLS 1.3: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
- Chrome and ECDSA P-256 CA keys: https://blog.google/security/keeping-https-connections-safe-in-chrome/

## What counts as ingress-nginx configuration

- A ConfigMap is read as the ingress-nginx controller ConfigMap only when its name, namespace or `app.kubernetes.io/name` label contains `ingress-nginx` or `nginx-ingress`. Other ConfigMaps with the same keys are ignored.
- In Helm values (`values.yaml`, `values.yml`, `values-*.yaml`), the scanner reads `controller.config` at the top level or under a key that contains `ingress-nginx` or `nginx-ingress` (a subchart).

## Helm charts

A directory with `Chart.yaml` is a chart.

When `helm` is on PATH, the scanner runs `helm template pqcscope .` in the chart directory, with the chart's own `values.yaml` and any dependencies already in `charts/`. Each rendered document is attributed to its template through helm's `# Source:` comment. Findings from rendered documents carry the template path but no line number, because rendered lines do not match template lines. The scanner never runs `helm dependency build` (it would fetch from the network); a chart whose dependencies are missing fails to render.

If helm is missing, if rendering fails (the reason is listed as not assessed against `Chart.yaml`), or with `--no-render` or `PQCSCOPE_INFRA_NO_RENDER=1`, the templates are read without Helm:

- `{{ .Values.a.b }}` is filled in from the chart's `values.yaml`. A `| default "x"` pipe is used when the value is missing, and `| quote` is honoured.
- A line that holds only a template action (`{{- if … }}`, `{{- end }}`) is dropped, so every conditional branch is read. Identical findings from both branches are reported once.
- Any other expression (`include`, `tpl`, functions) makes the value unresolved. An unresolved field that a rule needs is listed as not assessed. Names are shown as `<template>`.
- `_helpers.tpl` and other non-YAML files are not read by this scanner.

## Not assessed

Things the scanner sees but cannot judge are listed under **Not assessed (Kubernetes, Helm, cert-manager)** in text output and as SARIF `toolExecutionNotifications`:

- TLS Secret data that is not base64 PEM (placeholders, sealed or encrypted values)
- an Ingress `spec.tls[].secretName` whose Secret is not in the tree (unless cert-manager issues it)
- a CA Issuer whose `spec.ca.secretName` is neither a Secret nor a Certificate's `secretName` in the tree
- a private key algorithm that is templated or substituted (`$(VAR)`, Helm expressions)
- YAML that mentions `apiVersion:` but does not parse, and Helm templates that cannot be read without rendering

## Not implemented yet

- Helm `--set` overrides, extra values files and fetching chart dependencies
- Linkerd, Contour, Kong and other ingress controllers' TLS settings; Gateway API implementation-specific listener options
- cert-manager `CertificateRequest`, `Issuer` ACME account keys, Vault and Venafi issuers


## Kustomize

A directory with `kustomization.yaml` (or `kustomization.yml`) is an overlay.

When `kustomize build`, or else `kubectl kustomize`, is on PATH (and rendering is not turned off with `--no-render` or `PQCSCOPE_INFRA_NO_RENDER=1`), the scanner renders each overlay. Rendered objects are reported against the kustomization file with no line number. A finding for an object that a file in the tree already reports (same rule, kind, name, algorithm and severity) is not repeated, so a base that an overlay leaves alone is reported once. If the build fails, for example because a remote resource cannot be fetched, the reason is listed as not assessed and the built-in parser takes over.

Without a renderer, the built-in parser reads:

- `resources:`. Local files are scanned as files of the tree anyway. Remote resources (URLs, `github.com/...`, `?ref=`) and paths outside the scanned tree are listed as not assessed.
- `secretGenerator:` entries with `type: kubernetes.io/tls`. The `tls.crt` file is checked with the TLS Secret rules. The key file is left to the certificate and key inventory, which already reports a committed key.
- `configMapGenerator:` literals for an ingress-nginx controller ConfigMap (name, as for ConfigMaps).
- Inline strategic-merge `patches` / `patchesStrategicMerge`. Each patch is checked as a standalone object at the patch's line, so fields the patch does not set take cert-manager's defaults.
- JSON 6902 patches (`patchesJson6902` or inline `- op:` lists) and `helmCharts` are listed as not assessed.



## Gateway API, Istio and Traefik

| Rule | Severity | What it flags |
| --- | --- | --- |
| `istio-ecdh-curves-classical-only` | high | `meshConfig.tlsDefaults.ecdhCurves` (IstioOperator, or the `istio` ConfigMap's `mesh`) names no ML-KEM hybrid group |
| `istio-tls-max-protocol-below-tls13` | high | A Gateway server's `tls.maxProtocolVersion` is `TLSV1_0`, `TLSV1_1` or `TLSV1_2` |
| `istio-tls-cipher-suites-static-rsa` | medium | `tls.cipherSuites` (Gateway or mesh defaults) lists only static RSA key exchange |
| `traefik-curve-preferences-classical-only` | high | A TLSOption's `curvePreferences` names no ML-KEM hybrid group. This replaces Go's default list, which offers X25519MLKEM768 from Go 1.24 |
| `traefik-tls-max-version-below-tls13` | high | A TLSOption's `maxVersion` is below `VersionTLS13` |
| `traefik-cipher-suites-static-rsa` | medium | A TLSOption's `cipherSuites` lists only `TLS_RSA_WITH_*` suites |

- **Gateway API:** A `Gateway` listener's `tls.certificateRefs` Secrets are checked by the TLS Secret rules when they are in the tree, and listed as not assessed when they are not. A `BackendTLSPolicy`'s `caCertificateRefs` ConfigMaps are read, and their `ca.crt` certificates are checked with the TLS Secret certificate rules. Implementation-specific listener `tls.options` are not read.
- **Istio:** The scanner reads Gateway `servers[].tls`, `DestinationRule` `trafficPolicy.tls`, and mesh `tlsDefaults` (in `IstioOperator` `meshConfig`, or the `mesh` key of the `istio` ConfigMap). A `credentialName` Secret that is not in the tree is listed as not assessed. DestinationRule and PeerAuthentication have no cipher or curve fields. `minProtocolVersion` does not block TLS 1.3, so it is not a finding.
- **Traefik:** The scanner reads `TLSOption` (traefik.io and traefik.containo.us), and `tls.secretName` of `IngressRoute` and `IngressRouteTCP`.
