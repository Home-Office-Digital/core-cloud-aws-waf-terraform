variable "name_prefix" {
  type = string
}

variable "environment" {
  type = string
}

variable "aws_account_id" {
  description = "AWS account ID for fully-qualified WAF label keys (e.g. trusted-path labels). Pass from Terragrunt _env.hcl — do not declare aws_caller_identity in this module (Terragrunt generates it for the account guardrail)."
  type        = string
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "fms_tag_key" {
  type    = string
  default = "fms-managed"
}

variable "slots" {
  type = list(string)
}

variable "slot_config" {
  description = "Per-slot overrides. Optional include_account_ids / include_orgunit_ids put that slot on include_map. Optional exclude_account_ids / exclude_orgunit_ids add to exclude_map. FMS include_map and exclude_map are mutually exclusive: any include IDs omit all excludes for that slot. Attributes are optional so slots need not share the same keys."
  type = map(object({
    policy_selector               = optional(string)
    include_account_ids           = optional(list(string), [])
    include_orgunit_ids           = optional(list(string), [])
    exclude_account_ids           = optional(list(string), [])
    exclude_orgunit_ids           = optional(list(string), [])
    resource_type_list            = optional(list(string))
    enable_platform_baseline      = optional(bool)
    enable_essential              = optional(bool)
    essential_action_mode         = optional(string)
    enable_layer7_ddos            = optional(bool)
    enable_core_rule_set          = optional(bool)
    core_rule_set_override_action = optional(string)
    enable_ip_reputation          = optional(bool)
    enable_anonymous_ip           = optional(bool)
    enable_bot_control            = optional(bool)
    optimize_unassociated_web_acl = optional(bool)
  }))
  default = {}
}

############################################################
# Managed rule toggles (global defaults)
############################################################
variable "enable_core_rule_set" {
  type    = bool
  default = true
}

variable "enable_ip_reputation" {
  type    = bool
  default = true
}

variable "enable_anonymous_ip" {
  type    = bool
  default = true
}

variable "enable_bot_control" {
  type    = bool
  default = false
}

variable "enable_layer7_ddos" {
  type    = bool
  default = true
}

variable "antiddos_sensitivity_to_block" {
  type    = string
  default = "LOW"
}

variable "antiddos_challenge_usage" {
  type    = string
  default = "DISABLED"
}

variable "waf_log_destination_arn_by_slot" {
  description = "Map of slot => Firehose delivery stream ARN for WAF logging (streams must be named aws-waf-logs-*)."
  type        = map(string)
  default     = {}
}
variable "drop_healthcheck_logs" {
  description = "Drop ELB health check requests from WAF logs on every policy that has logging. Adds a COUNT labelling rule to each slot's emergency-first rule group and a logging filter (label AND ALLOW) to the FMS policies. Off by default."
  type        = bool
  default     = false
}
variable "healthcheck_source_cidrs" {
  description = "Source ranges (CIDR) that ELB health checks come from. Required when drop_healthcheck_logs is true; there is no default, so set it from the caller's own network ranges. Requests from outside these ranges are never labelled, so a spoofed ELB-HealthChecker user agent from elsewhere stays in the logs. A health check from a range that is not listed also stays in the logs. Do not include the EKS pod range, so a pod cannot hide its requests."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for c in var.healthcheck_source_cidrs : can(cidrnetmask(c))])
    error_message = "healthcheck_source_cidrs must be valid IPv4 CIDR blocks, for example 10.1.0.0/16."
  }
}

variable "platform_include_account_ids" {
  description = "Account IDs merged into include_map on platform default policies that already use include_map (slot_config include_account_ids or include_orgunit_ids)."
  type        = list(string)
  default     = []
}

variable "platform_include_orgunit_ids" {
  description = "OU IDs merged into include_map on platform default policies that already use include_map (slot_config include_account_ids or include_orgunit_ids)."
  type        = list(string)
  default     = []
}

variable "platform_exclude_account_ids" {
  description = "Account IDs to exclude from platform default FMS policies. Platform controlled."
  type        = list(string)
  default     = []
}

variable "platform_exclude_orgunit_ids" {
  description = "AWS Organizations OU IDs to exclude from all platform default FMS policies that use exclude_map (skipped on slots that use include_map)."
  type        = list(string)
  default     = []
}

############################################################
# Platform controls (Emergency + Baseline)
############################################################
variable "platform" {
  type = object({
    emergency = optional(object({
      block_ip_sets   = optional(any, {}) # global + per-slot keys
      block_countries = optional(any, {}) # global + per-slot keys
    }), {})

    baseline = optional(object({
      # TRUSTED (label-only -> platform:trusted)
      trusted_ip_sets   = optional(any, {}) # global + per-slot keys; uses "allowlist" list
      trusted_countries = optional(any, {}) # global + per-slot keys; list(string)

      # GENERIC TRUSTED REQUEST RULES
      # - global rules act as defaults
      # - slot rules with the same name override global rules for that slot
      trusted_request_rules = optional(map(list(object({
        name   = string
        action = string           # allow | count | block
        label  = optional(string) # used when action = count

        match = object({
          methods = optional(list(string), [])

          uri = optional(object({
            exact = optional(list(string), [])
            regex = optional(list(string), [])
          }), {})

          headers = optional(object({
            host = optional(object({
              exact = optional(list(string), [])
              regex = optional(list(string), [])
            }), {})

            required = optional(list(string), [])
          }), {})

          source = optional(object({
            ipv4_cidrs = optional(list(string), [])
          }), {})
        })
      }))), {})

      # CAPACITY
      capacity = optional(any, {})

      # BOT CONTROL RULE OVERRIDES
      # global key applies to all slots; per-slot keys override global values
      # Values: COUNT | BLOCK | ALLOW | NONE
      bot_control_rules = optional(any, {})

      # AWSManagedRulesCommonRuleSet per-rule overrides (same merge as bot_control_rules)
      # Values: COUNT | BLOCK | ALLOW | NONE
      core_rule_set_rules = optional(any, {})

      # COMMON = only COMMON rules active
      # TARGETED = COMMON + TGT_ rules active (default)
      bot_control_inspection_level = optional(string, "TARGETED")

      # BLOCKS
      block_ip_sets   = optional(any, {}) # global + per-slot keys; uses "blocklist" list
      block_countries = optional(any, {}) # global + per-slot keys; list(string)

      # OPERATIONAL ALLOW RULES
      operational_allow = optional(object({
        healthcheck_ip_sets = optional(any, {}) # global + per-slot keys; uses "allowlist"
        curl_ip_sets        = optional(any, {}) # global + per-slot keys; uses "allowlist"
      }), {})
    }), {})
  })

  default = {}
}

############################################################
# Tenants (ip_sets + geo per slot)
############################################################
variable "tenants" {
  description = "Map of tenant configurations."
  type = map(object({
    enabled             = bool
    enable_bot_control  = bool
    tags                = map(string)
    include_account_ids = optional(list(string), [])
    include_orgunit_ids = optional(list(string), [])
    exclude_account_ids = optional(list(string), [])

    slots = optional(list(string), [])

    ip_sets = optional(map(object({
      allowlist = list(string)
      blocklist = list(string)
    })), {})

    geo = optional(map(object({
      allow = list(string)
      block = list(string)
    })), {})
  }))
}