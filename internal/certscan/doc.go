// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package certscan inventories committed certificate and key material and
// raises post-quantum findings on it.
//
// It is deliberately self-contained: it depends only on the standard library
// and on pqcscope-common (finding, category, verdict, oid), and it has its own
// Result type and its own text and SARIF writers. That lets it merge cleanly
// alongside the nginx/sshd detector, which has its own result, report and rules
// packages; the two can be unified later by pointing both at one Result type.
//
// Nothing in this package keeps private-key bytes. Private keys are parsed
// only far enough to learn the algorithm and size, and the decoded bytes are
// cleared straight after. An Item has no field that could hold key material.
package certscan
