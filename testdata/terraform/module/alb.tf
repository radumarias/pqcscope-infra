# Fixture: terraform-aws-modules/alb/aws module call, as in that module's examples.

module "alb" {
  source  = "terraform-aws-modules/alb/aws"
  version = "~> 9.0"

  name   = "example"
  vpc_id = "vpc-123"

  listeners = {
    ex-http-https-redirect = {
      port     = 80
      protocol = "HTTP"
      redirect = {
        port        = "443"
        protocol    = "HTTPS"
        status_code = "HTTP_301"
      }
    }
    ex-classical = {
      port            = 443
      protocol        = "HTTPS"
      ssl_policy      = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"
      certificate_arn = "arn:aws:acm:eu-west-1:123456789012:certificate/abc"
    }
    ex-pq = {
      port            = 8443
      protocol        = "HTTPS"
      ssl_policy      = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
      certificate_arn = "arn:aws:acm:eu-west-1:123456789012:certificate/abc"
    }
  }
}
