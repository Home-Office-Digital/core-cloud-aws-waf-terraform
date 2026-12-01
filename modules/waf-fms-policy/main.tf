locals {
  # Fully qualified label added by the emergency-first rule group:
  # awswaf:<account>:rulegroup:<rule group name>:platform:healthcheck
  healthcheck_rg_parts = (
    var.platform_emergency_first_rule_group_arn == null
    ? null
    : try(regex("^arn:aws[a-z-]*:wafv2:[^:]+:([0-9]{12}):regional/rulegroup/([^/]+)/", var.platform_emergency_first_rule_group_arn), null)
  )
  healthcheck_label = (
    local.healthcheck_rg_parts == null
    ? null
    : "awswaf:${local.healthcheck_rg_parts[0]}:rulegroup:${local.healthcheck_rg_parts[1]}:platform:healthcheck"
  )
  logging_filter_configs = (
    var.drop_healthcheck_logs && local.healthcheck_label != null
    ? {
      defaultBehavior = "KEEP"
      filters = [
        {
          behavior    = "DROP"
          requirement = "MEETS_ALL"
          conditions = [
            { labelNameCondition = local.healthcheck_label },
            { actionCondition = "ALLOW" },
          ]
        }
      ]
    }
    : null
  )
  logging_config = (
    var.waf_log_destination_arn != null
    ? {
      loggingConfiguration = {
        logDestinationConfigs = [var.waf_log_destination_arn]
        redactedFields        = []
        loggingFilterConfigs  = local.logging_filter_configs
      }
    }
    : {}
  )

  core_rule_set_action_overrides = [
    for rule_name, action in var.core_rule_set_rules : {
      name = rule_name
      actionToUse = (
        action == "COUNT" ? { count = {} } :
        action == "BLOCK" ? { block = {} } :
        action == "ALLOW" ? { allow = {} } :
        null
      )
    }
    if action != "NONE"
  ]

  ############################################################
  # 1) Platform Emergency Rule Groups (optional)
  ############################################################
  rg_platform_emergency_first = var.platform_emergency_first_rule_group_arn == null ? null : {
    ruleGroupType              = "RuleGroup"
    ruleGroupArn               = var.platform_emergency_first_rule_group_arn
    overrideAction             = { type = "NONE" }
    managedRuleGroupIdentifier = null
    sampledRequestsEnabled     = true
    excludeRules               = []
  }

  rg_platform_emergency_last = var.platform_emergency_last_rule_group_arn == null ? null : {
    ruleGroupType              = "RuleGroup"
    ruleGroupArn               = var.platform_emergency_last_rule_group_arn
    overrideAction             = { type = "NONE" }
    managedRuleGroupIdentifier = null
    sampledRequestsEnabled     = true
    excludeRules               = []
  }

  ############################################################
  # 1b) Platform Baseline Rule Group (optional)
  ############################################################
  rg_platform_baseline = var.platform_baseline_rule_group_arn == null ? null : {
    ruleGroupType              = "RuleGroup"
    ruleGroupArn               = var.platform_baseline_rule_group_arn
    overrideAction             = { type = "NONE" }
    managedRuleGroupIdentifier = null
    sampledRequestsEnabled     = true
    excludeRules               = []
  }

  ############################################################
  # 2) Essential Rule Groups (optional)
  ############################################################
  rg_essential = var.essential_rule_group_arn == null ? null : {
    ruleGroupType              = "RuleGroup"
    ruleGroupArn               = var.essential_rule_group_arn
    overrideAction             = { type = "NONE" }
    managedRuleGroupIdentifier = null
    sampledRequestsEnabled     = true
    excludeRules               = []
  }

  rg_tenant = var.tenant_rule_group_arn == null ? null : {
    ruleGroupType              = "RuleGroup"
    ruleGroupArn               = var.tenant_rule_group_arn
    overrideAction             = { type = "NONE" }
    managedRuleGroupIdentifier = null
    sampledRequestsEnabled     = true
    excludeRules               = []
  }

  ############################################################
  # 3) AWS managed rule groups
  ############################################################
  rg_antiddos = var.enable_layer7_ddos ? {
    ruleGroupType          = "ManagedRuleGroup"
    ruleGroupArn           = null
    overrideAction         = { type = "NONE" }
    sampledRequestsEnabled = true
    excludeRules           = []
    managedRuleGroupIdentifier = {
      versionEnabled       = null
      version              = null
      vendorName           = "AWS"
      managedRuleGroupName = "AWSManagedRulesAntiDDoSRuleSet"
      managedRuleGroupConfigs = [
        {
          awsmanagedRulesAntiDDoSRuleSet = {
            sensitivityToBlock = var.antiddos_sensitivity_to_block
            clientSideActionConfig = {
              challenge = {
                usageOfAction = var.antiddos_challenge_usage
              }
            }
          }
        }
      ]
    }
  } : null

  managed_groups = [
    var.enable_core_rule_set ? {
      ruleGroupType          = "ManagedRuleGroup"
      ruleGroupArn           = null
      overrideAction         = { type = var.core_rule_set_override_action }
      sampledRequestsEnabled = true
      excludeRules           = []
      managedRuleGroupIdentifier = {
        versionEnabled       = null
        version              = null
        vendorName           = "AWS"
        managedRuleGroupName = "AWSManagedRulesCommonRuleSet"
      }
      ruleActionOverrides = length(local.core_rule_set_action_overrides) > 0 ? local.core_rule_set_action_overrides : null
    } : null,

    var.enable_ip_reputation ? {
      ruleGroupType          = "ManagedRuleGroup"
      ruleGroupArn           = null
      overrideAction         = { type = "NONE" }
      sampledRequestsEnabled = true
      excludeRules           = []
      managedRuleGroupIdentifier = {
        versionEnabled       = null
        version              = null
        vendorName           = "AWS"
        managedRuleGroupName = "AWSManagedRulesAmazonIpReputationList"
      }
    } : null,

    var.enable_anonymous_ip ? {
      ruleGroupType          = "ManagedRuleGroup"
      ruleGroupArn           = null
      overrideAction         = { type = "NONE" }
      sampledRequestsEnabled = true
      excludeRules           = []
      managedRuleGroupIdentifier = {
        versionEnabled       = null
        version              = null
        vendorName           = "AWS"
        managedRuleGroupName = "AWSManagedRulesAnonymousIpList"
      }
    } : null,

    var.enable_bot_control ? {
      ruleGroupType          = "ManagedRuleGroup"
      ruleGroupArn           = null
      overrideAction         = { type = "NONE" }
      sampledRequestsEnabled = true
      excludeRules           = []
      managedRuleGroupIdentifier = {
        versionEnabled       = null
        version              = null
        vendorName           = "AWS"
        managedRuleGroupName = "AWSManagedRulesBotControlRuleSet"
        managedRuleGroupConfigs = [
          {
            awsmanagedRulesBotControlRuleSet = {
              inspectionLevel = var.bot_control_inspection_level
            }
          }
        ]
      }
      # Only emit overrides for rules not set to NONE
      ruleActionOverrides = length([
        for k, v in var.bot_control_rules : k if v != "NONE"
        ]) > 0 ? [
        for rule_name, action in var.bot_control_rules :
        {
          name = rule_name
          actionToUse = (
            action == "COUNT" ? { count = {} } :
            action == "BLOCK" ? { block = {} } :
            action == "ALLOW" ? { allow = {} } :
            null
          )
        }
        if action != "NONE"
      ] : null
    } : null,

    local.rg_antiddos
  ]

  ############################################################
  # 4) Rule ordering (layered, deterministic)
  ############################################################
  pre_rules = [
    for rg in concat(
      var.platform_emergency_first_rule_group_arn != null ? [local.rg_platform_emergency_first] : [],
      var.platform_baseline_rule_group_arn != null ? [local.rg_platform_baseline] : [],
      var.essential_rule_group_arn != null ? [local.rg_essential] : [],
      local.managed_groups,
      var.tenant_rule_group_arn != null ? [local.rg_tenant] : []
    ) : rg if rg != null
  ]

  post_rules = [
    for rg in concat(
      var.platform_emergency_last_rule_group_arn != null ? [local.rg_platform_emergency_last] : []
    ) : rg if rg != null
  ]

  managed_service_data = jsonencode(
    merge(
      {
        type                                    = "WAFV2"
        preProcessRuleGroups                    = local.pre_rules
        postProcessRuleGroups                   = local.post_rules
        defaultAction                           = { type = "ALLOW" }
        customRequestHandling                   = null
        customResponse                          = null
        overrideCustomerWebACLAssociation       = false
        sampledRequestsEnabledForDefaultActions = true
        optimizeUnassociatedWebACL              = var.optimize_unassociated_web_acl
        webACLSource                            = "DEFAULT"
      },
      local.logging_config
    )
  )

  ############################################################
  # 5) Policy name
  ############################################################
  policy_name = (
    var.tenant != null
    ? "${var.name_prefix}-tenant-${var.tenant}-waf-policy-${var.slot}"
    : "${var.name_prefix}-platform-waf-policy-${var.slot}"
  )

  ############################################################
  # 6) FMS resource scoping (SELECTOR-DRIVEN MODEL)
  ############################################################
  # Tagging model (2 paths + exception):
  # A) org-default catch-all: no waf:coverage tag
  # B) dedicated opt-in: waf:coverage=custom + selector/slot/(tenant)
  # C) full opt-out: waf:coverage=custom + waf:opt-out=true
  # Catch-all excludes waf:coverage=custom so B and C both skip it.
  tenant_match_tags = merge(
    {
      "waf:coverage" = "custom"
      "waf:selector" = "tenant"
      "waf:slot"     = var.slot
    },
    var.tenant != null ? { "waf:tenant" = var.tenant } : {}
  )

  default_include_match_tags = {
    "waf:coverage" = "custom"
    "waf:selector" = "default_include"
    "waf:slot"     = var.slot
  }

  default_exclusion_tags = {
    "waf:coverage" = "custom"
  }

  exclude_mode = (var.policy_selector == "default")

  effective_include_tags = (
    var.resource_tags != null
    ? var.resource_tags
    : (
      var.policy_selector == "tenant"
      ? local.tenant_match_tags
      : local.default_include_match_tags
    )
  )

  effective_resource_tags = local.exclude_mode ? local.default_exclusion_tags : local.effective_include_tags

  policy_tags = merge(
    var.tags,
    {
      "waf:env"      = var.environment
      "waf:slot"     = var.slot
      "waf:selector" = var.policy_selector
    },
    var.tenant != null ? { "waf:tenant" = var.tenant } : {}
  )
}

resource "aws_fms_policy" "this" {
  name                = local.policy_name
  remediation_enabled = true

  # AWS provider: a one-element resource_type_list is unsupported and causes
  # perpetual plan drift; use resource_type for a single type instead.
  resource_type      = length(var.resource_type_list) == 1 ? var.resource_type_list[0] : null
  resource_type_list = length(var.resource_type_list) > 1 ? var.resource_type_list : null

  dynamic "include_map" {
    for_each = (length(var.include_account_ids) > 0 || length(var.include_orgunit_ids) > 0) ? [1] : []
    content {
      account = length(var.include_account_ids) > 0 ? var.include_account_ids : null
      orgunit = length(var.include_orgunit_ids) > 0 ? var.include_orgunit_ids : null
    }
  }

  dynamic "exclude_map" {
    for_each = (length(var.exclude_account_ids) > 0 || length(var.exclude_orgunit_ids) > 0) ? [1] : []
    content {
      account = length(var.exclude_account_ids) > 0 ? var.exclude_account_ids : null
      orgunit = length(var.exclude_orgunit_ids) > 0 ? var.exclude_orgunit_ids : null
    }
  }

  resource_tags         = local.effective_resource_tags
  exclude_resource_tags = local.exclude_mode

  delete_unused_fm_managed_resources = true
  delete_all_policy_resources        = true

  security_service_policy_data {
    type                 = "WAFV2"
    managed_service_data = local.managed_service_data
  }

  tags = local.policy_tags

  lifecycle {
    precondition {
      condition     = var.policy_selector != "tenant" || length(var.include_account_ids) > 0 || length(var.include_orgunit_ids) > 0
      error_message = "Tenant policies must set include_account_ids and/or include_orgunit_ids — tenant policies cannot be org-wide."
    }
    precondition {
      condition     = var.policy_selector != "tenant" || (var.tenant != null && var.tenant_rule_group_arn != null)
      error_message = "When policy_selector=tenant, you must set tenant and tenant_rule_group_arn."
    }
    precondition {
      condition     = var.policy_selector == "tenant" || var.tenant == null
      error_message = "tenant must be null unless policy_selector=tenant."
    }
    precondition {
      condition = !(
        (length(var.include_account_ids) > 0 || length(var.include_orgunit_ids) > 0) &&
        (length(var.exclude_account_ids) > 0 || length(var.exclude_orgunit_ids) > 0)
      )
      error_message = "FMS include_map and exclude_map are mutually exclusive. Do not set include_account_ids/include_orgunit_ids together with exclude_account_ids/exclude_orgunit_ids."
    }
  }
}