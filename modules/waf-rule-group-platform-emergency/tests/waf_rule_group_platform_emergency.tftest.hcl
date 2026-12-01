mock_provider "aws" {}

run "plan_builds_both_emergency_rules_when_inputs_exist" {
  command = plan

  variables {
    name_prefix     = "acme"
    environment     = "prod"
    slot            = "blue"
    kind            = "first"
    block_ipset_arn = "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/block/12345678-1234-1234-1234-123456789012"
    block_countries = ["RU", "CN"]
    tags = {
      owner = "security"
    }
  }

  assert {
    condition     = output.rule_group_name == "acme-platform-emergency-first-blue"
    error_message = "Emergency rule group name should include kind and slot."
  }

  assert {
    condition     = aws_wafv2_rule_group.this.tags["waf:type"] == "emergency-first"
    error_message = "Emergency rule group should tag its kind in waf:type."
  }

  assert {
    condition     = length(aws_wafv2_rule_group.this.rule) == 2
    error_message = "Providing both IP and geo blocks should emit both emergency rules."
  }
}

run "plan_skips_optional_rules_without_inputs" {
  command = plan

  variables {
    name_prefix = "acme"
    environment = "prod"
    slot        = "green"
    kind        = "last"
  }

  assert {
    condition     = output.rule_group_name == "acme-platform-emergency-last-green"
    error_message = "Emergency naming should stay stable without optional rules."
  }

  assert {
    condition     = length(aws_wafv2_rule_group.this.rule) == 0
    error_message = "Without emergency inputs, no emergency rules should be created."
  }
}
run "healthcheck_label_rule_added_on_first_group_only" {
  command = plan

  variables {
    name_prefix           = "acme"
    environment           = "prod"
    slot                  = "blue"
    kind                  = "first"
    healthcheck_ipset_arn = "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/hc/12345678-1234-1234-1234-123456789012"
  }

  assert {
    condition     = length(aws_wafv2_rule_group.this.rule) == 1
    error_message = "A health check label rule should be the only rule when no block inputs are given."
  }

  assert {
    condition     = [for r in aws_wafv2_rule_group.this.rule : r.name][0] == "platform-healthcheck-label"
    error_message = "The labelling rule should be named platform-healthcheck-label."
  }

  assert {
    condition     = [for r in aws_wafv2_rule_group.this.rule : r.priority][0] == 3
    error_message = "The labelling rule must not collide with the block rules (priorities 1 and 2)."
  }

  # The rule must only LABEL: COUNT, never allow, block, captcha or challenge.
  assert {
    condition = (
      length(one(aws_wafv2_rule_group.this.rule).action[0].count) == 1 &&
      length(one(aws_wafv2_rule_group.this.rule).action[0].allow) == 0 &&
      length(one(aws_wafv2_rule_group.this.rule).action[0].block) == 0 &&
      length(one(aws_wafv2_rule_group.this.rule).action[0].captcha) == 0 &&
      length(one(aws_wafv2_rule_group.this.rule).action[0].challenge) == 0
    )
    error_message = "The labelling rule must use COUNT only. Any terminating action would skip the later security rules."
  }

  assert {
    condition = (
      length(one(aws_wafv2_rule_group.this.rule).rule_label) == 1 &&
      one(one(aws_wafv2_rule_group.this.rule).rule_label).name == "platform:healthcheck"
    )
    error_message = "The rule must emit exactly the platform:healthcheck label the logging filter looks for."
  }

  # All three conditions must be AND-ed: source IP set, GET, ELB-HealthChecker user agent.
  assert {
    condition = length(one(aws_wafv2_rule_group.this.rule).statement[0].and_statement[0].statement) == 3
    error_message = "The rule must AND exactly three conditions (source IP set, method, user agent)."
  }

  assert {
    condition = (
      length(one(aws_wafv2_rule_group.this.rule).statement[0].and_statement[0].statement[0].ip_set_reference_statement) == 1 &&
      one(aws_wafv2_rule_group.this.rule).statement[0].and_statement[0].statement[0].ip_set_reference_statement[0].arn == var.healthcheck_ipset_arn
    )
    error_message = "The source must be restricted to the supplied IP set, so an internet client cannot get the log-suppression label by spoofing the user agent."
  }

  assert {
    condition = (
      one(aws_wafv2_rule_group.this.rule).statement[0].and_statement[0].statement[1].byte_match_statement[0].search_string == "GET" &&
      one(aws_wafv2_rule_group.this.rule).statement[0].and_statement[0].statement[1].byte_match_statement[0].positional_constraint == "EXACTLY" &&
      length(one(aws_wafv2_rule_group.this.rule).statement[0].and_statement[0].statement[1].byte_match_statement[0].field_to_match[0].method) == 1
    )
    error_message = "The method condition must be an exact GET match on the request method."
  }

  assert {
    condition = (
      one(aws_wafv2_rule_group.this.rule).statement[0].and_statement[0].statement[2].byte_match_statement[0].search_string == "ELB-HealthChecker/" &&
      one(aws_wafv2_rule_group.this.rule).statement[0].and_statement[0].statement[2].byte_match_statement[0].positional_constraint == "STARTS_WITH" &&
      one(aws_wafv2_rule_group.this.rule).statement[0].and_statement[0].statement[2].byte_match_statement[0].field_to_match[0].single_header[0].name == "user-agent"
    )
    error_message = "The user agent condition must be STARTS_WITH ELB-HealthChecker/ on the user-agent header."
  }
}

run "healthcheck_label_rule_not_added_on_last_group" {
  command = plan

  variables {
    name_prefix           = "acme"
    environment           = "prod"
    slot                  = "blue"
    kind                  = "last"
    healthcheck_ipset_arn = "arn:aws:wafv2:us-east-1:111122223333:regional/ipset/hc/12345678-1234-1234-1234-123456789012"
  }

  assert {
    condition     = length(aws_wafv2_rule_group.this.rule) == 0
    error_message = "The labelling rule belongs in the emergency-first group only."
  }
}

run "healthcheck_label_rule_off_without_ipset" {
  command = plan

  variables {
    name_prefix = "acme"
    environment = "prod"
    slot        = "blue"
    kind        = "first"
  }

  assert {
    condition     = length(aws_wafv2_rule_group.this.rule) == 0
    error_message = "Without the IP set the labelling rule must not be created."
  }
}
