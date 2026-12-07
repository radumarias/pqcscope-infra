# Fixture: aws_acm_certificate key_algorithm.

resource "aws_acm_certificate" "rsa_2048" {
  domain_name       = "rsa2048.example.com"
  validation_method = "DNS"
  key_algorithm     = "RSA_2048"
}

resource "aws_acm_certificate" "rsa_4096" {
  domain_name       = "rsa4096.example.com"
  validation_method = "DNS"
  key_algorithm     = "RSA_4096"
}

resource "aws_acm_certificate" "ec_p256" {
  domain_name       = "p256.example.com"
  validation_method = "DNS"
  key_algorithm     = "EC_prime256v1"
}

resource "aws_acm_certificate" "ec_p384" {
  domain_name       = "p384.example.com"
  validation_method = "DNS"
  key_algorithm     = "EC_secp384r1"
}

# Imported certificates may still be RSA_1024.
resource "aws_acm_certificate" "rsa_1024" {
  private_key       = file("legacy.key")
  certificate_body  = file("legacy.crt")
  key_algorithm     = "RSA_1024"
}

# No key_algorithm: not assessed (the key comes from the imported material or
# the ACM default).
resource "aws_acm_certificate" "default" {
  domain_name       = "default.example.com"
  validation_method = "DNS"
}

variable "algorithm" {
  type = string
}

resource "aws_acm_certificate" "from_unknown_var" {
  domain_name       = "var.example.com"
  validation_method = "DNS"
  key_algorithm     = var.algorithm
}
