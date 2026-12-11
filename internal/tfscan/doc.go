// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package tfscan finds quantum-vulnerable cryptography settings in Terraform
// (.tf, HCL) files: AWS load balancer listener TLS policies, ACM certificate key
// algorithms, and the hashicorp/tls provider's keys and certificates.
//
// Detection parses the files with hashicorp/hcl and evaluates only literal
// values, plus variable defaults and locals in the same directory (a Terraform
// module). It never runs terraform, reads state, or contacts AWS. Anything it
// cannot resolve (a module input, a function call, a for_each value) is listed
// as not assessed rather than guessed.
package tfscan
