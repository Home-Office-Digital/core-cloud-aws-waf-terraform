output "rule_group_arn" {
  value = aws_wafv2_rule_group.this.arn
}

output "rule_group_id" {
  value = aws_wafv2_rule_group.this.id
}

output "rule_group_name" {
  value = aws_wafv2_rule_group.this.name
}
output "action_mode" {
  description = "Action the rate and body-size rules use: block or count."
  value       = var.action_mode
}
