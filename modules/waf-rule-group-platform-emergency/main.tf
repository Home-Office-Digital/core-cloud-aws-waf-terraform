locals {
  name = "${var.name_prefix}-platform-emergency-${var.kind}-${var.slot}"
}

resource "aws_wafv2_rule_group" "this" {
  name        = local.name
  description = "Platform emergency ${var.kind} rule group for slot ${var.slot}"
  scope       = "REGIONAL"
  capacity    = 50

  dynamic "rule" {
    for_each = var.block_ipset_arn == null ? [] : [1]
    content {
      name     = "platform-emergency-ip-block"
      priority = 1

      action {
        block {}
      }

      statement {
        ip_set_reference_statement {
          arn = var.block_ipset_arn
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "platform_emergency_ip_block_${var.kind}_${var.slot}"
        sampled_requests_enabled   = true
      }
    }
  }

  dynamic "rule" {
    for_each = length(var.block_countries) == 0 ? [] : [1]
    content {
      name     = "platform-emergency-geo-block"
      priority = 2

      action {
        block {}
      }

      statement {
        geo_match_statement {
          country_codes = var.block_countries
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "platform_emergency_geo_block_${var.kind}_${var.slot}"
        sampled_requests_enabled   = true
      }
    }
  }

  # ELB health check label (log filtering only, never blocks or allows).
  # Requires a private source address, so an internet client that spoofs the
  # ELB-HealthChecker user agent is not labelled and stays in the logs.
  dynamic "rule" {
    for_each = (var.kind == "first" && var.healthcheck_ipset_arn != null) ? [1] : []
    content {
      name     = "platform-healthcheck-label"
      priority = 3
      action {
        count {}
      }
      rule_label {
        name = "platform:healthcheck"
      }
      statement {
        and_statement {
          statement {
            ip_set_reference_statement {
              arn = var.healthcheck_ipset_arn
            }
          }
          statement {
            byte_match_statement {
              search_string         = "GET"
              positional_constraint = "EXACTLY"
              field_to_match {
                method {}
              }
              text_transformation {
                priority = 0
                type     = "NONE"
              }
            }
          }
          statement {
            byte_match_statement {
              search_string         = "ELB-HealthChecker/"
              positional_constraint = "STARTS_WITH"
              field_to_match {
                single_header {
                  name = "user-agent"
                }
              }
              text_transformation {
                priority = 0
                type     = "NONE"
              }
            }
          }
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "platform_healthcheck_label_${var.slot}"
        sampled_requests_enabled   = false
      }
    }
  }
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "platform_emergency_${var.kind}_${var.slot}"
    sampled_requests_enabled   = true
  }

  tags = merge(var.tags, {
    "waf:slot"   = var.slot
    "waf:policy" = "platform"
    "waf:type"   = "emergency-${var.kind}"
    "waf:env"    = var.environment
  })
}