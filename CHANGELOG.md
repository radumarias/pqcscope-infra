# Changelog

## v0.2.0 (11 December 2026)

- I2: group-list ratings (pq-on, pq-available, classical-only) and stack-version pinning for go.mod and container base images ([docs/ratings.md](docs/ratings.md)).
- I4: offline pcap and pcapng reading of TLS and SSH handshakes; never connects anywhere ([docs/pcap.md](docs/pcap.md)).
- I1: opt-in live probing (`pqcscope-infra probe`) of explicit or confirmed TLS and SSH targets, rated classical, pq-offered, pq-preferred or pq-required, and `scan --emit-targets` probe-target candidates from nginx and sshd ([docs/probe.md](docs/probe.md)).

## v0.1.0 (11 December 2026)

This is the first tagged release. pqcscope-infra is a static, rule-based scanner for quantum-vulnerable cryptography in infrastructure configs. It emits text, SARIF 2.1.0 and a CycloneDX 1.7 CBOM.

- **Hybrid key exchange omitted or disabled:**
  - nginx `ssl_ecdh_curve` and OpenSSH `KexAlgorithms`
  - HAProxy, Apache httpd, Caddy and Envoy group lists and TLS 1.3 ceilings
  - ingress-nginx, Istio, Traefik and Gateway API
  - OpenVPN, IPsec (strongSwan, libreswan) IKE proposals and IKEv1
  - WireGuard peers without a PresharedKey
  - PostgreSQL, MySQL/MariaDB, Redis/Valkey and MongoDB TLS settings
  - Ansible variables and the config lines tasks write
- **Certificates and keys:** inventory of committed PEM/DER material, ECDSA P-256 CA (Chrome distrust), NIST IR 8547 2030/2035 validity, expired and expiring soon, committed private keys. The same checks run on certificates in Kubernetes TLS Secrets and Kustomize generators.
- **Terraform:**
  - AWS load balancer `ssl_policy` (post-quantum policies recognised), ACM key algorithm, `hashicorp/tls`
  - Azure Key Vault keys and certificates
  - Google Cloud KMS keys and CA Service CAs
- **Kubernetes:** manifests, Helm charts (`helm template` when available, a built-in reader otherwise), Kustomize (`kustomize build` or a built-in reader) and cert-manager.
- **GitHub Action** with `format`, `output`, `fail-on` and `no-render` inputs, all validated and passed through the environment.
- **Precision:** the labelled fixtures are at 100% precision and recall, and the public-corpus triage is in [docs/precision.md](docs/precision.md).
