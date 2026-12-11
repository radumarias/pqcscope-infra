# Fixture: aws_lb_listener / aws_alb_listener ssl_policy.

# Acceptance case 1: the provider default. protocol is HTTPS and ssl_policy is
# unset, so ELBSecurityPolicy-2016-08 applies.
resource "aws_lb_listener" "default_policy" {
  load_balancer_arn = aws_lb.front.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = aws_acm_certificate.front.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.front.arn
  }
}

# The same default written out, as in the provider's own example.
resource "aws_lb_listener" "explicit_2016_08" {
  load_balancer_arn = aws_lb.front.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
  certificate_arn   = aws_acm_certificate.front.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.front.arn
  }
}

# A TLS 1.3 policy without PQ is still classical-only key exchange.
resource "aws_lb_listener" "tls13_no_pq" {
  load_balancer_arn = aws_lb.front.arn
  port              = 8443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"
  certificate_arn   = aws_acm_certificate.front.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.front.arn
  }
}

# Acceptance case 2: a documented PQ policy (the one AWS recommends).
resource "aws_lb_listener" "res_pq" {
  load_balancer_arn = aws_lb.front.arn
  port              = 9443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
  certificate_arn   = aws_acm_certificate.front.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.front.arn
  }
}

# The FIPS twin AWS also recommends.
resource "aws_alb_listener" "res_fips_pq" {
  load_balancer_arn = aws_lb.front.arn
  port              = 10443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09"
  certificate_arn   = aws_acm_certificate.front.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.front.arn
  }
}

# A FIPS policy without PQ: the fix points at the FIPS PQ twin.
resource "aws_lb_listener" "fips_no_pq" {
  load_balancer_arn = aws_lb.front.arn
  port              = 11443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"
  certificate_arn   = aws_acm_certificate.front.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.front.arn
  }
}

# Network Load Balancer TLS listener with an old policy.
resource "aws_lb_listener" "nlb_tls" {
  load_balancer_arn = aws_lb.net.arn
  port              = 443
  protocol          = "TLS"
  ssl_policy        = "ELBSecurityPolicy-TLS-1-2-2017-01"
  certificate_arn   = aws_acm_certificate.front.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.front.arn
  }
}

# RFC 9151 policy: classical, with a CNSA 2.0 interop recommendation.
resource "aws_lb_listener" "rfc9151" {
  load_balancer_arn = aws_lb.front.arn
  port              = 12443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07"
  certificate_arn   = aws_acm_certificate.front.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.front.arn
  }
}

# A policy the docs list as backend-only cannot be selected on a listener.
resource "aws_lb_listener" "backend_only_policy" {
  load_balancer_arn = aws_lb.front.arn
  port              = 13443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07"
  certificate_arn   = aws_acm_certificate.front.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.front.arn
  }
}
