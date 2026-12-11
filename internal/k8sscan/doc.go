// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package k8sscan finds quantum-vulnerable cryptography in Kubernetes
// manifests, Helm charts and cert-manager resources.
//
// It reads YAML files (.yaml, .yml) and looks at:
//
//   - Secrets of type kubernetes.io/tls: the certificate's key algorithm, an
//     ECDSA P-256 CA certificate, and a committed private key;
//   - ingress-nginx settings (the controller ConfigMap, Ingress annotations and
//     controller.config in Helm values): classical-only ssl-ecdh-curve lists,
//     ssl-protocols without TLS 1.3, and ssl-ciphers lists with only static RSA
//     key exchange;
//   - cert-manager Certificates, the Certificates that cert-manager's
//     ingress-shim creates from Ingress annotations, and Issuers and
//     ClusterIssuers (used to tell a self-signed root CA from an intermediate).
//
// Helm templates are read without Helm: {{ .Values.x.y }} (with an optional
// default or quote) is filled in from the chart's values.yaml, lines that hold
// only a template action are dropped, so every conditional branch is read, and
// any other template expression makes the value unresolved. A field that
// matters but is unresolved is listed as not assessed rather than guessed.
package k8sscan
