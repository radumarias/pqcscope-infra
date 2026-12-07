# Fixture: listeners where ssl_policy does not apply. No findings expected.

resource "aws_lb_listener" "http_redirect" {
  load_balancer_arn = aws_lb.front.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"

    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "default_protocol" {
  load_balancer_arn = aws_lb.front.arn
  port              = 8080

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.front.arn
  }
}

resource "aws_lb_listener" "tcp_passthrough" {
  load_balancer_arn = aws_lb.net.arn
  port              = 5432
  protocol          = "TCP"
  ssl_policy        = "ELBSecurityPolicy-2016-08"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.db.arn
  }
}

# Comments and strings that merely mention a policy are not findings.
resource "aws_lb_target_group" "front" {
  name        = "ELBSecurityPolicy-2016-08"
  port        = 80
  protocol    = "HTTP"
  vpc_id      = "vpc-123"
  target_type = "ip"
}
