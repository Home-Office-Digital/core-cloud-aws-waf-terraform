variable "name_prefix" {
  type = string
}

variable "slot" {
  type = string
}

# "first" or "last" (or whatever you standardize on)
variable "kind" {
  type = string
}

variable "block_ipset_arn" {
  type    = string
  default = null
}

# ISO 3166-1 alpha-2, e.g. ["RU","CN"]
variable "block_countries" {
  type    = list(string)
  default = []
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "environment" {
  description = "Environment identifier (dev/prod)."
  type        = string
}
variable "healthcheck_ipset_arn" {
  description = "IP set of private source ranges. When set and kind is \"first\", adds a COUNT rule that labels ELB health checks (platform:healthcheck) so they can be dropped from WAF logs. Null disables the rule."
  type        = string
  default     = null
}
