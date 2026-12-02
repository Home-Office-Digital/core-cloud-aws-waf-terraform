locals {

  # Tenant accounts only affect platform exclusion if the tenant is enabled
  # and resolves to at least one effective slot.
  active_tenant_defined_exclusions = distinct(flatten([
    for tenant_name, tenant in var.tenants :
    (
      try(tenant.enabled, true) && length(local.tenant_slots[tenant_name]) > 0
      ? try(tenant.exclude_account_ids, [])
      : []
    )
  ]))

  active_tenant_included_accounts = distinct(flatten([
    for tenant_name, tenant in var.tenants :
    (
      try(tenant.enabled, true) && length(local.tenant_slots[tenant_name]) > 0
      ? try(tenant.include_account_ids, [])
      : []
    )
  ]))

  effective_platform_exclude = distinct(concat(
    var.platform_exclude_account_ids,
    local.active_tenant_defined_exclusions,
    local.active_tenant_included_accounts
  ))

  # Optional include_map / exclude_map for default policies.
  # A slot uses include_map only when that slot lists include accounts/OUs.
  # Platform include lists are merged onto those include-map slots only.
  # FMS allows one map per policy: include-map slots omit exclude_map.
  default_policy_include_account_ids = {
    for slot in var.slots :
    slot => (
      length(try(var.slot_config[slot].include_account_ids, [])) > 0 ||
      length(try(var.slot_config[slot].include_orgunit_ids, [])) > 0
      ? distinct(concat(
        var.platform_include_account_ids,
        try(var.slot_config[slot].include_account_ids, [])
      ))
      : []
    )
  }

  default_policy_include_orgunit_ids = {
    for slot in var.slots :
    slot => (
      length(try(var.slot_config[slot].include_account_ids, [])) > 0 ||
      length(try(var.slot_config[slot].include_orgunit_ids, [])) > 0
      ? distinct(concat(
        var.platform_include_orgunit_ids,
        try(var.slot_config[slot].include_orgunit_ids, [])
      ))
      : []
    )
  }

  # Console: Manage unassociated web ACLs. false = Disabled (keep WebACL with no match).
  # Blue slots and org-default stay visible; green stays optimized unless slot_config overrides.
  optimize_unassociated_web_acl_by_slot = {
    for slot in var.slots :
    slot => coalesce(
      try(var.slot_config[slot].optimize_unassociated_web_acl, null),
      slot == "org-default" || can(regex("-blue$", slot)) ? false : true
    )
  }

  default_policy_uses_include_map = {
    for slot in var.slots :
    slot => (
      length(local.default_policy_include_account_ids[slot]) > 0 ||
      length(local.default_policy_include_orgunit_ids[slot]) > 0
    )
  }

  default_policy_exclude_account_ids = {
    for slot in var.slots :
    slot => local.default_policy_uses_include_map[slot] ? [] : distinct(concat(
      local.effective_platform_exclude,
      try(var.slot_config[slot].exclude_account_ids, [])
    ))
  }

  default_policy_exclude_orgunit_ids = {
    for slot in var.slots :
    slot => local.default_policy_uses_include_map[slot] ? [] : distinct(concat(
      var.platform_exclude_orgunit_ids,
      try(var.slot_config[slot].exclude_orgunit_ids, [])
    ))
  }

  ############################################################
  # Slots per tenant:
  # - if tenant.slots set -> use it
  # - else -> derive from populated tenant config
  ############################################################
  tenant_slots = {
    for tenant_name, tenant in var.tenants :
    tenant_name => (
      try(length(tenant.slots), 0) > 0
      ? tenant.slots
      : distinct(concat(
        [
          for slot, cfg in try(tenant.ip_sets, {}) : slot
          if length(try(cfg.allowlist, [])) > 0 || length(try(cfg.blocklist, [])) > 0
        ],
        [
          for slot, cfg in try(tenant.geo, {}) : slot
          if length(try(cfg.allow, [])) > 0 || length(try(cfg.block, [])) > 0
        ]
      ))
    )
  }

  ############################################################
  # Build <tenant>-<slot> matrix and attach ip_sets/geo per slot
  ############################################################
  tenant_slot_matrix = {
    for item in flatten([
      for tenant_name, tenant in var.tenants : (
        try(tenant.enabled, true) ? [
          for slot in local.tenant_slots[tenant_name] : {
            key    = "${tenant_name}-${slot}"
            tenant = tenant_name
            slot   = slot

            ip_sets = lookup(try(tenant.ip_sets, {}), slot, {
              allowlist = []
              blocklist = []
            })

            geo = lookup(try(tenant.geo, {}), slot, {
              allow = []
              block = []
            })
          }
        ] : []
      )
    ]) : item.key => item
  }

  ############################################################
  # Platform emergency per-slot (merge global + slot-specific)
  ############################################################
  platform_emergency_by_slot = {
    for slot in var.slots : slot => {
      block_ips = distinct(concat(
        try(var.platform.emergency.block_ip_sets.global.blocklist, []),
        try(var.platform.emergency.block_ip_sets[slot].blocklist, [])
      ))

      block_countries = distinct(concat(
        try(var.platform.emergency.block_countries.global, []),
        try(var.platform.emergency.block_countries[slot], [])
      ))
    }
  }

  ############################################################
  # Trusted request rules:
  # - global rules act as defaults
  # - slot rules with the same name override global rules
  ############################################################
  merged_trusted_request_rules_by_slot = {
    for slot in var.slots : slot => values(merge(
      {
        for rule in try(var.platform.baseline.trusted_request_rules.global, []) :
        rule.name => rule
      },
      {
        for rule in try(var.platform.baseline.trusted_request_rules[slot], []) :
        rule.name => rule
      }
    ))
  }

  ############################################################
  # Bot control rules per-slot (merge global + slot-specific)
  # Slot-specific values override global values for the same key
  ############################################################
  merged_bot_control_rules_by_slot = {
    for slot in var.slots : slot => merge(
      try(var.platform.baseline.bot_control_rules.global, {}),
      try(var.platform.baseline.bot_control_rules[slot], {})
    )
  }

  merged_core_rule_set_rules_by_slot = {
    for slot in var.slots : slot => merge(
      try(var.platform.baseline.core_rule_set_rules.global, {}),
      try(var.platform.baseline.core_rule_set_rules[slot], {})
    )
  }

  ############################################################
  # Per-slot platform rule group toggles (default: enabled)
  ############################################################
  enable_essential_by_slot = {
    for slot in var.slots :
    slot => coalesce(try(var.slot_config[slot].enable_essential, null), true)
  }

  enable_platform_baseline_by_slot = {
    for slot in var.slots :
    slot => coalesce(try(var.slot_config[slot].enable_platform_baseline, null), true)
  }

  slots_with_essential = toset([
    for slot in var.slots : slot if local.enable_essential_by_slot[slot]
  ])

  ############################################################
  # Platform baseline per-slot (merge global + slot-specific)
  ############################################################
  platform_baseline_by_slot = {
    for slot in var.slots : slot => {
      trusted_ips = distinct(concat(
        try(var.platform.baseline.trusted_ip_sets.global.allowlist, []),
        try(var.platform.baseline.trusted_ip_sets[slot].allowlist, [])
      ))

      block_ips = distinct(concat(
        try(var.platform.baseline.block_ip_sets.global.blocklist, []),
        try(var.platform.baseline.block_ip_sets[slot].blocklist, [])
      ))

      block_countries = distinct(concat(
        try(var.platform.baseline.block_countries.global, []),
        try(var.platform.baseline.block_countries[slot], [])
      ))

      capacity = try(
        var.platform.baseline.capacity[slot],
        var.platform.baseline.capacity.global,
        50
      )

      trusted_request_rules = local.merged_trusted_request_rules_by_slot[slot]
    }
    if local.enable_platform_baseline_by_slot[slot]
  }
}

############################################################
# TENANT ACCOUNT VALIDATION
# Validate only tenants that would actually create policies.
# Empty or inactive tenant definitions should not fail account-scope validation.
############################################################
resource "terraform_data" "tenant_account_validation" {
  for_each = {
    for tenant_name, tenant in var.tenants :
    tenant_name => tenant
    if try(tenant.enabled, true)
    && length(local.tenant_slots[tenant_name]) > 0
    && length(try(tenant.include_account_ids, [])) == 0
    && length(try(tenant.include_orgunit_ids, [])) == 0
  }

  lifecycle {
    precondition {
      condition     = each.value == null
      error_message = "Tenant '${each.key}' resolves to one or more active slots but does not define include_account_ids or include_orgunit_ids. Tenant policies must be scoped and cannot be org-wide."
    }
  }
}

############################################################
# ESSENTIAL RULE GROUPS
############################################################
module "essential_rule_groups" {
  source = "../waf-rule-group-essential"

  for_each = local.slots_with_essential
  action_mode = coalesce(try(var.slot_config[each.value].essential_action_mode, null), "block")

  name_prefix = var.name_prefix
  environment = var.environment
  slot        = each.value
  tags        = var.tags

  trusted_path_label_key = "platform:trusted:path"
}

############################################################
# PLATFORM BASELINE - TRUSTED IP SET (label-only)
############################################################
resource "aws_wafv2_ip_set" "platform_baseline_trusted" {
  for_each = {
    for slot, v in local.platform_baseline_by_slot :
    slot => v if length(v.trusted_ips) > 0
  }

  name               = "${var.name_prefix}-platform-baseline-trusted-${each.key}"
  description        = "Platform baseline trusted set label-only for slot ${each.key}"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = each.value.trusted_ips

  tags = merge(var.tags, {
    "waf:policy" = "platform"
    "waf:slot"   = each.key
    "waf:type"   = "baseline-trusted"
  })

  lifecycle {
    create_before_destroy = true
  }
}

############################################################
# PLATFORM BASELINE - BLOCK IP SET
############################################################
resource "aws_wafv2_ip_set" "platform_baseline_block" {
  for_each = {
    for slot, v in local.platform_baseline_by_slot :
    slot => v if length(v.block_ips) > 0
  }

  name               = "${var.name_prefix}-platform-baseline-block-${each.key}"
  description        = "Platform baseline blocklist for slot ${each.key}"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = each.value.block_ips

  tags = merge(var.tags, {
    "waf:policy" = "platform"
    "waf:slot"   = each.key
    "waf:type"   = "baseline-blocklist"
  })

  lifecycle {
    create_before_destroy = true
  }
}

############################################################
# PLATFORM BASELINE RULE GROUP
############################################################
module "platform_baseline" {
  source = "../waf-rule-group-platform-baseline"

  for_each = local.platform_baseline_by_slot

  name_prefix = var.name_prefix
  environment = var.environment
  slot        = each.key

  trusted_ipset_arn = try(aws_wafv2_ip_set.platform_baseline_trusted[each.key].arn, null)

  block_ipset_arn = try(aws_wafv2_ip_set.platform_baseline_block[each.key].arn, null)
  block_countries = each.value.block_countries

  trusted_request_rules = [
    for rule in each.value.trusted_request_rules : {
      name   = rule.name
      action = rule.action
      label  = try(rule.label, null)

      methods = try(rule.match.methods, [])

      uri_exact = try(rule.match.uri.exact, [])
      uri_regex = try(rule.match.uri.regex, [])

      host_exact = try(rule.match.headers.host.exact, [])
      host_regex = try(rule.match.headers.host.regex, [])

      required_headers = try(rule.match.headers.required, [])

      source_ipv4_cidrs = try(rule.match.source.ipv4_cidrs, [])
    }
  ]

  capacity = each.value.capacity

  healthcheck_allow_ipset_arn = try(aws_wafv2_ip_set.platform_healthcheck_allow[each.key].arn, null)
  curl_allow_ipset_arn        = try(aws_wafv2_ip_set.platform_curl_allow[each.key].arn, null)

  tags = var.tags
}

############################################################
# PLATFORM EMERGENCY IP SETS (block only)
############################################################
resource "aws_wafv2_ip_set" "platform_emergency_block" {
  for_each = {
    for slot, v in local.platform_emergency_by_slot :
    slot => v
    if length(v.block_ips) > 0
  }

  name               = "${var.name_prefix}-platform-emergency-block-${each.key}"
  description        = "Platform emergency blocklist for slot ${each.key}"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = each.value.block_ips

  tags = merge(var.tags, {
    "waf:policy" = "platform"
    "waf:slot"   = each.key
    "waf:type"   = "emergency-blocklist"
  })

  lifecycle {
    create_before_destroy = true
  }
}

############################################################
# HEALTH CHECK SOURCES (log filtering)
############################################################
resource "aws_wafv2_ip_set" "healthcheck_sources" {
  count              = var.drop_healthcheck_logs ? 1 : 0
  name               = "${var.name_prefix}-platform-healthcheck-sources"
  description        = "Private source ranges for ELB health check log filtering"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = var.healthcheck_source_cidrs

  tags = merge(var.tags, {
    "waf:policy" = "platform"
    "waf:type"   = "healthcheck-sources"
  })

  lifecycle {
    create_before_destroy = true

    precondition {
      condition     = length(var.healthcheck_source_cidrs) > 0
      error_message = "drop_healthcheck_logs needs healthcheck_source_cidrs: list the source ranges ELB health checks come from."
    }
  }
}

############################################################
# PLATFORM EMERGENCY RULE GROUPS (FIRST + LAST)
############################################################
module "platform_emergency_first" {
  source = "../waf-rule-group-platform-emergency"

  for_each = local.platform_emergency_by_slot

  name_prefix = var.name_prefix
  environment = var.environment
  slot        = each.key
  kind        = "first"

  block_ipset_arn       = try(aws_wafv2_ip_set.platform_emergency_block[each.key].arn, null)
  healthcheck_ipset_arn = try(aws_wafv2_ip_set.healthcheck_sources[0].arn, null)
  block_countries       = each.value.block_countries

  tags = var.tags
}

module "platform_emergency_last" {
  source = "../waf-rule-group-platform-emergency"

  for_each = local.platform_emergency_by_slot

  name_prefix = var.name_prefix
  environment = var.environment
  slot        = each.key
  kind        = "last"

  block_ipset_arn = try(aws_wafv2_ip_set.platform_emergency_block[each.key].arn, null)
  block_countries = each.value.block_countries

  tags = var.tags
}

############################################################
# TENANT IP SETS
############################################################
resource "aws_wafv2_ip_set" "tenant_allow" {
  for_each = {
    for k, v in local.tenant_slot_matrix :
    k => v
    if length(v.ip_sets.allowlist) > 0
  }

  name               = "${var.name_prefix}-allow-${each.value.tenant}-${each.value.slot}"
  description        = "Allowlist for ${each.key}"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = each.value.ip_sets.allowlist

  tags = merge(var.tags, {
    "waf:tenant" = each.value.tenant
    "waf:slot"   = each.value.slot
    "waf:type"   = "allowlist"
  })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_wafv2_ip_set" "tenant_block" {
  for_each = {
    for k, v in local.tenant_slot_matrix :
    k => v
    if length(v.ip_sets.blocklist) > 0
  }

  name               = "${var.name_prefix}-block-${each.value.tenant}-${each.value.slot}"
  description        = "Blocklist for ${each.key}"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = each.value.ip_sets.blocklist

  tags = merge(var.tags, {
    "waf:tenant" = each.value.tenant
    "waf:slot"   = each.value.slot
    "waf:type"   = "blocklist"
  })

  lifecycle {
    create_before_destroy = true
  }
}

############################################################
# TENANT RULE GROUPS (IP sets + geo)
############################################################
module "tenant_rule_groups" {
  source = "../waf-rule-group-tenant-custom"

  for_each = local.tenant_slot_matrix

  name_prefix = var.name_prefix
  tenant      = each.value.tenant
  slot        = each.value.slot

  allow_ipset_arn = try(aws_wafv2_ip_set.tenant_allow[each.key].arn, null)
  block_ipset_arn = try(aws_wafv2_ip_set.tenant_block[each.key].arn, null)

  allow_countries = try(each.value.geo.allow, [])
  block_countries = try(each.value.geo.block, [])

  tags = var.tags
}

############################################################
# DEFAULT POLICIES
############################################################
module "default_policies" {
  source = "../waf-fms-policy"

  for_each = toset(var.slots)

  name_prefix = var.name_prefix
  environment = var.environment
  slot        = each.value

  essential_rule_group_arn = try(module.essential_rule_groups[each.value].rule_group_arn, null)

  tenant_rule_group_arn = null
  tenant                = null

  include_account_ids = local.default_policy_include_account_ids[each.value]
  include_orgunit_ids = local.default_policy_include_orgunit_ids[each.value]
  exclude_account_ids = local.default_policy_exclude_account_ids[each.value]
  exclude_orgunit_ids = local.default_policy_exclude_orgunit_ids[each.value]

  policy_selector = coalesce(try(var.slot_config[each.value].policy_selector, null), "default_include")

  resource_type_list = coalesce(
    try(var.slot_config[each.value].resource_type_list, null),
    [
      "AWS::ElasticLoadBalancingV2::LoadBalancer",
      "AWS::ApiGateway::Stage",
    ]
  )

  enable_core_rule_set = coalesce(try(var.slot_config[each.value].enable_core_rule_set, null), var.enable_core_rule_set)
  enable_ip_reputation = coalesce(try(var.slot_config[each.value].enable_ip_reputation, null), var.enable_ip_reputation)
  enable_anonymous_ip  = coalesce(try(var.slot_config[each.value].enable_anonymous_ip, null), var.enable_anonymous_ip)
  enable_bot_control   = coalesce(try(var.slot_config[each.value].enable_bot_control, null), var.enable_bot_control)
  enable_layer7_ddos   = coalesce(try(var.slot_config[each.value].enable_layer7_ddos, null), var.enable_layer7_ddos)

  core_rule_set_override_action = coalesce(
    try(var.slot_config[each.value].core_rule_set_override_action, null),
    "NONE"
  )

  bot_control_rules            = local.merged_bot_control_rules_by_slot[each.value]
  bot_control_inspection_level = try(var.platform.baseline.bot_control_inspection_level, "TARGETED")
  core_rule_set_rules          = local.merged_core_rule_set_rules_by_slot[each.value]

  antiddos_sensitivity_to_block = var.antiddos_sensitivity_to_block
  antiddos_challenge_usage      = var.antiddos_challenge_usage

  fms_tag_key = var.fms_tag_key

  platform_baseline_rule_group_arn        = try(module.platform_baseline[each.value].rule_group_arn, null)
  platform_emergency_first_rule_group_arn = try(module.platform_emergency_first[each.value].rule_group_arn, null)
  platform_emergency_last_rule_group_arn  = try(module.platform_emergency_last[each.value].rule_group_arn, null)

  waf_log_destination_arn = try(var.waf_log_destination_arn_by_slot[each.value], null)
  drop_healthcheck_logs   = var.drop_healthcheck_logs

  optimize_unassociated_web_acl = local.optimize_unassociated_web_acl_by_slot[each.value]

  tags = var.tags
}

############################################################
# TENANT POLICIES
############################################################
module "tenant_policies" {
  source = "../waf-fms-policy"

  for_each = local.tenant_slot_matrix

  depends_on = [
    module.default_policies
  ]

  name_prefix     = var.name_prefix
  environment     = var.environment
  tenant          = each.value.tenant
  slot            = each.value.slot
  policy_selector = "tenant"

  essential_rule_group_arn = try(module.essential_rule_groups[each.value.slot].rule_group_arn, null)
  tenant_rule_group_arn    = module.tenant_rule_groups[each.key].rule_group_arn

  include_account_ids = try(var.tenants[each.value.tenant].include_account_ids, [])
  include_orgunit_ids = try(var.tenants[each.value.tenant].include_orgunit_ids, [])

  resource_type_list = coalesce(
    try(var.slot_config[each.value.slot].resource_type_list, null),
    [
      "AWS::ElasticLoadBalancingV2::LoadBalancer",
      "AWS::ApiGateway::Stage",
    ]
  )

  enable_core_rule_set = coalesce(try(var.slot_config[each.value.slot].enable_core_rule_set, null), var.enable_core_rule_set)
  enable_ip_reputation = coalesce(try(var.slot_config[each.value.slot].enable_ip_reputation, null), var.enable_ip_reputation)
  enable_anonymous_ip  = coalesce(try(var.slot_config[each.value.slot].enable_anonymous_ip, null), var.enable_anonymous_ip)
  enable_layer7_ddos   = coalesce(try(var.slot_config[each.value.slot].enable_layer7_ddos, null), var.enable_layer7_ddos)

  core_rule_set_override_action = coalesce(
    try(var.slot_config[each.value.slot].core_rule_set_override_action, null),
    "NONE"
  )

  core_rule_set_rules = local.merged_core_rule_set_rules_by_slot[each.value.slot]

  enable_bot_control = try(
    var.tenants[each.value.tenant].enable_bot_control,
    coalesce(try(var.slot_config[each.value.slot].enable_bot_control, null), var.enable_bot_control)
  )

  antiddos_sensitivity_to_block = var.antiddos_sensitivity_to_block
  antiddos_challenge_usage      = var.antiddos_challenge_usage

  fms_tag_key = var.fms_tag_key

  platform_baseline_rule_group_arn        = try(module.platform_baseline[each.value.slot].rule_group_arn, null)
  platform_emergency_first_rule_group_arn = try(module.platform_emergency_first[each.value.slot].rule_group_arn, null)
  platform_emergency_last_rule_group_arn  = try(module.platform_emergency_last[each.value.slot].rule_group_arn, null)

  waf_log_destination_arn = try(var.waf_log_destination_arn_by_slot[each.value.slot], null)
  drop_healthcheck_logs   = var.drop_healthcheck_logs

  # Keep the historic tenant fallback (true). Regex used to run on the tenant
  # matrix object, so can(...) was always false and every tenant policy was true.
  # Honour slot_config.optimize_unassociated_web_acl when set; do not inherit
  # the platform org-default/blue false fallback.
  optimize_unassociated_web_acl = coalesce(
    try(var.slot_config[each.value.slot].optimize_unassociated_web_acl, null),
    true
  )

  tags = var.tags
}

resource "aws_wafv2_ip_set" "platform_healthcheck_allow" {
  for_each = {
    for slot in var.slots : slot => distinct(concat(
      try(var.platform.baseline.operational_allow.healthcheck_ip_sets.global.allowlist, []),
      try(var.platform.baseline.operational_allow.healthcheck_ip_sets[slot].allowlist, [])
    ))
    if local.enable_platform_baseline_by_slot[slot] && length(distinct(concat(
      try(var.platform.baseline.operational_allow.healthcheck_ip_sets.global.allowlist, []),
      try(var.platform.baseline.operational_allow.healthcheck_ip_sets[slot].allowlist, [])
    ))) > 0
  }

  name               = "${var.name_prefix}-healthcheck-${each.key}"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = each.value

  tags = merge(var.tags, {
    "waf:slot" = each.key
  })
}

resource "aws_wafv2_ip_set" "platform_curl_allow" {
  for_each = {
    for slot in var.slots : slot => distinct(concat(
      try(var.platform.baseline.operational_allow.curl_ip_sets.global.allowlist, []),
      try(var.platform.baseline.operational_allow.curl_ip_sets[slot].allowlist, [])
    ))
    if local.enable_platform_baseline_by_slot[slot] && length(distinct(concat(
      try(var.platform.baseline.operational_allow.curl_ip_sets.global.allowlist, []),
      try(var.platform.baseline.operational_allow.curl_ip_sets[slot].allowlist, [])
    ))) > 0
  }

  name               = "${var.name_prefix}-curl-${each.key}"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = each.value

  tags = merge(var.tags, {
    "waf:slot" = each.key
  })
}