# Fixture: variable defaults and locals resolve; anything else is "not assessed".

variable "policy" {
  type    = string
  default = "ELBSecurityPolicy-TLS13-1-3-2021-06"
}

variable "no_default_policy" {
  type = string
}

locals {
  edge_policy = "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09"
  chosen      = local.edge_policy
}

resource "aws_lb_listener" "from_var_default" {
  load_balancer_arn = aws_lb.front.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = var.policy
}

resource "aws_lb_listener" "from_local" {
  load_balancer_arn = aws_lb.front.arn
  port              = 444
  protocol          = "HTTPS"
  ssl_policy        = local.chosen
}

resource "aws_lb_listener" "var_without_default" {
  load_balancer_arn = aws_lb.front.arn
  port              = 445
  protocol          = "HTTPS"
  ssl_policy        = var.no_default_policy
}

resource "aws_lb_listener" "function_call" {
  load_balancer_arn = aws_lb.front.arn
  port              = 446
  protocol          = "HTTPS"
  ssl_policy        = coalesce(var.no_default_policy, "ELBSecurityPolicy-TLS13-1-3-2021-06")
}

resource "aws_lb_listener" "unknown_protocol_no_policy" {
  load_balancer_arn = aws_lb.front.arn
  port              = 447
  protocol          = var.no_default_policy
}
