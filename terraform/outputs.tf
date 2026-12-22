output "aws_region" {
  description = "Active deployment region enforcing Malaysian PDPA data residency."
  value       = var.aws_region
}

output "vpc_id" {
  description = "ID of the MegaMart multi-AZ 3-tier VPC."
  value       = aws_vpc.megamart.id
}

output "public_subnet_ids" {
  description = "Public edge subnet IDs hosting the ALB and NAT Gateways."
  value       = aws_subnet.public[*].id
}

output "app_private_subnet_ids" {
  description = "Private application subnet IDs hosting the EC2 Auto Scaling Group."
  value       = aws_subnet.app_private[*].id
}

output "db_isolated_subnet_ids" {
  description = "Isolated database subnet IDs hosting Multi-AZ Amazon RDS for SQL Server."
  value       = aws_subnet.db_isolated[*].id
}

output "alb_dns_name" {
  description = "DNS endpoint of the HTTPS Application Load Balancer."
  value       = aws_lb.megamart.dns_name
}

output "asg_name" {
  description = "Name of the private application Auto Scaling Group."
  value       = aws_autoscaling_group.app.name
}

output "rds_endpoint" {
  description = "Private internal endpoint of the Multi-AZ Amazon RDS SQL Server instance."
  value       = aws_db_instance.megamart.address
}

output "rds_master_user_secret_arn" {
  description = "ARN of the AWS Secrets Manager secret storing the managed RDS master credentials."
  value       = aws_db_instance.megamart.master_user_secret[0].secret_arn
}

output "kms_key_arn" {
  description = "ARN of the Customer Managed KMS key encrypting MegaMart data at rest."
  value       = aws_kms_key.megamart.arn
}

output "backup_vault_arn" {
  description = "ARN of the encrypted AWS Backup vault."
  value       = aws_backup_vault.megamart.arn
}

output "ops_sns_topic_arn" {
  description = "ARN of the encrypted SNS topic receiving CloudWatch operational alarms."
  value       = aws_sns_topic.ops_alerts.arn
}
