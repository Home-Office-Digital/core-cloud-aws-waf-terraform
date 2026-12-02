mock_provider "aws" {}

run "default_plan_builds_all_essential_rules" {
  command = plan

  variables {
    name_prefix = "acme"
    environment = "dev"
    slot        = "blue"
    tags = {
      owner = "security"
    }
    trusted_path_label_key = "awswaf:111122223333:label:platform:trusted:path"
  }

  assert {
    condition     = output.rule_group_name == "acme-platform-essential-blue"
    error_message = "Essential rule group name should include the prefix and slot."
  }

  assert {
    condition     = aws_wafv2_rule_group.this.tags["waf:kind"] == "essential"
    error_message = "Essential rule group should be tagged with waf:kind=essential."
  }

  assert {
    condition     = length(aws_wafv2_rule_group.this.rule) == 4
    error_message = "Default essential configuration should emit all four protective rules."
  }
}

run "disabled_toggles_remove_optional_rules" {
  command = plan

  variables {
    name_prefix         = "acme"
    environment         = "dev"
    slot                = "green"
    enable_global_rate  = false
    enable_get_rate     = false
    enable_write_rate   = false
    enable_body_size    = false
  }

  assert {
    condition     = output.rule_group_name == "acme-platform-essential-green"
    error_message = "Rule group naming should stay stable when rules are disabled."
  }

  assert {
    condition     = length(aws_wafv2_rule_group.this.rule) == 0
    error_message = "Disabling every essential toggle should remove all optional rules."
  }
}
run "default_mode_blocks_all_four_rules" {
  command = plan
  variables {
    name_prefix            = "acme"
    environment            = "dev"
    slot                   = "blue"
    trusted_path_label_key = "awswaf:111122223333:label:platform:trusted:path"
  }
  assert {
    condition     = length(aws_wafv2_rule_group.this.rule) == 4
    error_message = "Expected all four essential rules."
  }
  assert {
    condition = alltrue([
      for r in aws_wafv2_rule_group.this.rule :
      length(r.action[0].block) == 1 && length(r.action[0].count) == 0
    ])
    error_message = "By default rate-global, rate-get, rate-write and body-size must all block."
  }
  assert {
    condition     = output.action_mode == "block"
    error_message = "action_mode should default to block."
  }
}
run "count_mode_counts_all_four_rules" {
  command = plan
  variables {
    name_prefix            = "acme"
    environment            = "dev"
    slot                   = "blue"
    action_mode            = "count"
    trusted_path_label_key = "awswaf:111122223333:label:platform:trusted:path"
  }
  assert {
    condition     = length(aws_wafv2_rule_group.this.rule) == 4
    error_message = "Expected all four essential rules."
  }
  assert {
    condition = alltrue([
      for r in aws_wafv2_rule_group.this.rule :
      length(r.action[0].count) == 1 && length(r.action[0].block) == 0
    ])
    error_message = "In count mode rate-global, rate-get, rate-write and body-size must all count."
  }
  assert {
    condition = toset([for r in aws_wafv2_rule_group.this.rule : r.name]) == toset(["rate-global", "rate-get", "rate-write", "body-size"])
    error_message = "The four expected rules should be present."
  }
}
run "invalid_action_mode_is_rejected" {
  command = plan
  variables {
    name_prefix = "acme"
    environment = "dev"
    slot        = "blue"
    action_mode = "allow"
  }
  expect_failures = [var.action_mode]
}
