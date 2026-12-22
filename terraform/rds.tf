# =============================================================================
# Multi-AZ Private Encrypted Amazon RDS for SQL Server + AWS Backup Governance
# =============================================================================

resource "aws_db_subnet_group" "megamart" {
  name        = "${var.project_name}-${var.environment}-db-subnet-group"
  description = "Isolated multi-AZ database subnets for MegaMart SQL Server."
  subnet_ids  = aws_subnet.db_isolated[*].id

  tags = {
    Name = "${var.project_name}-${var.environment}-db-subnet-group"
  }
}

resource "aws_db_instance" "megamart" {
  identifier     = "${var.project_name}-${var.environment}-sqlserver"
  engine         = var.rds_engine
  engine_version = var.rds_engine_version
  license_model  = "license-included"
  instance_class = var.rds_instance_class

  # High-IOPS transactional gp3 storage with KMS encryption at rest
  storage_type          = "gp3"
  allocated_storage     = var.rds_allocated_storage
  max_allocated_storage = var.rds_max_allocated_storage
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.megamart.arn

  # Zero hardcoded passwords: credentials generated & rotated in AWS Secrets Manager
  username                      = var.db_master_username
  manage_master_user_password   = true
  master_user_secret_kms_key_id = aws_kms_key.megamart.arn

  # Strict isolation & Multi-AZ synchronous standby failover
  multi_az               = true
  publicly_accessible    = false
  db_subnet_group_name   = aws_db_subnet_group.megamart.name
  vpc_security_group_ids = [aws_security_group.db.id]
  port                   = 1433

  # Automated point-in-time recovery & deletion safeguards (02:00-03:00 MYT)
  backup_retention_period   = var.rds_backup_retention_period
  backup_window             = "18:00-19:00"
  maintenance_window        = "sun:19:30-sun:20:30"
  copy_tags_to_snapshot     = true
  deletion_protection       = var.enable_deletion_protection
  skip_final_snapshot       = false
  final_snapshot_identifier = "${var.project_name}-${var.environment}-sqlserver-final"

  # Auditable telemetry & automated minor patching
  auto_minor_version_upgrade        = true
  enabled_cloudwatch_logs_exports   = ["error", "agent"]
  performance_insights_enabled      = true
  performance_insights_kms_key_id   = aws_kms_key.megamart.arn

  tags = {
    Name = "${var.project_name}-${var.environment}-sqlserver"
    Tier = "Isolated-Database"
  }
}

# -----------------------------------------------------------------------------
# Centralized AWS Backup Vault & Daily 7-Day Retention Plan
# -----------------------------------------------------------------------------
resource "aws_backup_vault" "megamart" {
  name        = "${var.project_name}-${var.environment}-backup-vault"
  kms_key_arn = aws_kms_key.megamart.arn
}

resource "aws_backup_plan" "megamart_daily" {
  name = "${var.project_name}-${var.environment}-daily-plan"

  rule {
    rule_name         = "daily-rds-recovery-points"
    target_vault_name = aws_backup_vault.megamart.name
    schedule          = "cron(0 18 * * ? *)"

    lifecycle {
      delete_after = 35
    }
  }
}

resource "aws_iam_role" "aws_backup" {
  name = "${var.project_name}-${var.environment}-backup-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "backup.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "aws_backup_service" {
  role       = aws_iam_role.aws_backup.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
}

resource "aws_backup_selection" "rds" {
  name         = "${var.project_name}-${var.environment}-rds-selection"
  iam_role_arn = aws_iam_role.aws_backup.arn
  plan_id      = aws_backup_plan.megamart_daily.id
  resources    = [aws_db_instance.megamart.arn]
}
