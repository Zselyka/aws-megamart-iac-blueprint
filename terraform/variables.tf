variable "project_name" {
  description = "Short identifier prefix applied to all MegaMart AWS resources."
  type        = string
  default     = "megamart-retail"
}

variable "environment" {
  description = "Deployment environment label (e.g., prod, staging)."
  type        = string
  default     = "prod"

  validation {
    condition     = contains(["prod", "staging"], var.environment)
    error_message = "Environment must be either 'prod' or 'staging'."
  }
}

variable "owner" {
  description = "Owning engineering team tag for AWS Config governance and cost allocation."
  type        = string
  default     = "cloud-infrastructure-team"
}

variable "cost_center" {
  description = "Finance cost-center tag enforced across all regional resources."
  type        = string
  default     = "MY-RETAIL-OPS-01"
}

variable "aws_region" {
  description = "Target AWS Region. Defaults to AWS Asia Pacific (Malaysia) ap-southeast-5 for PDPA data residency."
  type        = string
  default     = "ap-southeast-5"

  validation {
    condition     = var.aws_region == "ap-southeast-5"
    error_message = "Regulated MegaMart Malaysian workloads must target AWS Asia Pacific (Malaysia) ap-southeast-5."
  }
}

variable "availability_zones" {
  description = "Minimum two Availability Zones inside ap-southeast-5 for multi-AZ high availability."
  type        = list(string)
  default     = ["ap-southeast-5a", "ap-southeast-5b"]

  validation {
    condition     = length(var.availability_zones) >= 2
    error_message = "At least two Availability Zones are required to satisfy MegaMart HA requirements."
  }
}

variable "vpc_cidr" {
  description = "Primary IPv4 CIDR block for the MegaMart hybrid cloud VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "public_subnet_cidrs" {
  description = "CIDR blocks for public ALB and NAT Gateway subnets across two AZs."
  type        = list(string)
  default     = ["10.20.1.0/24", "10.20.2.0/24"]
}

variable "app_private_subnet_cidrs" {
  description = "CIDR blocks for private ASP.NET Core / .NET POS application subnets across two AZs."
  type        = list(string)
  default     = ["10.20.11.0/24", "10.20.12.0/24"]
}

variable "db_isolated_subnet_cidrs" {
  description = "CIDR blocks for isolated Amazon RDS for SQL Server subnets (zero internet routing)."
  type        = list(string)
  default     = ["10.20.21.0/24", "10.20.22.0/24"]
}

variable "enable_branch_vpn" {
  description = "Provision redundant Site-to-Site IPsec VPN connection resources for retail branch edge routers."
  type        = bool
  default     = false
}

variable "branch_customer_gateway_ip" {
  description = "Sanitized documentation placeholder for the pilot branch firewall WAN IP (RFC 5737 TEST-NET-3)."
  type        = string
  default     = "203.0.113.10"
}

variable "branch_office_cidrs" {
  description = "On-premises retail branch RFC 1918 LAN prefixes reachable over dual Site-to-Site VPN tunnels."
  type        = list(string)
  default     = ["10.100.0.0/16"]
}

variable "acm_certificate_arn" {
  description = "AWS Certificate Manager (ACM) ARN in ap-southeast-5 for ALB HTTPS TLS 1.3/1.2 termination."
  type        = string
  default     = "arn:aws:acm:ap-southeast-5:<AWS_ACCOUNT_ID>:certificate/<ACM_CERT_ID>"
}

variable "app_ami_id" {
  description = "Hardened custom Golden AMI containing Nginx reverse proxy and ASP.NET Core inventory runtime."
  type        = string
  default     = "ami-00000000000000000"
}

variable "app_instance_type" {
  description = "EC2 instance type for the application Auto Scaling Group."
  type        = string
  default     = "t3.medium"
}

variable "app_port" {
  description = "Internal HTTP reverse-proxy port listened on by EC2 application targets behind the ALB."
  type        = number
  default     = 8080
}

variable "asg_min_size" {
  description = "Minimum healthy application instances distributed across AZs."
  type        = number
  default     = 2

  validation {
    condition     = var.asg_min_size >= 2
    error_message = "ASG minimum capacity must be at least 2 to survive single-AZ failure."
  }
}

variable "asg_desired_capacity" {
  description = "Baseline desired application instance count."
  type        = number
  default     = 2
}

variable "asg_max_size" {
  description = "Upper scale-out bound during seasonal retail peaks (e.g., festive checkout surges)."
  type        = number
  default     = 4
}

variable "asg_cpu_target_utilization" {
  description = "Target average CPU utilization percentage for ASG target-tracking scaling."
  type        = number
  default     = 60
}

variable "rds_engine" {
  description = "Amazon RDS SQL Server engine edition for production Multi-AZ synchronous replication."
  type        = string
  default     = "sqlserver-se"
}

variable "rds_engine_version" {
  description = "Major/minor Amazon RDS for SQL Server engine version."
  type        = string
  default     = "16.00.4135.4.v1"
}

variable "rds_instance_class" {
  description = "Amazon RDS DB instance class sized for consolidated 15-branch retail transactions."
  type        = string
  default     = "db.m6i.large"
}

variable "rds_allocated_storage" {
  description = "Initial gp3 allocated storage in GiB for transactional SQL Server workloads."
  type        = number
  default     = 100
}

variable "rds_max_allocated_storage" {
  description = "Storage autoscaling ceiling in GiB."
  type        = number
  default     = 500
}

variable "rds_backup_retention_period" {
  description = "Automated RDS backup retention in days (minimum 7 days for retail audit & recovery)."
  type        = number
  default     = 7

  validation {
    condition     = var.rds_backup_retention_period >= 7
    error_message = "Automated RDS backup retention must be at least 7 days."
  }
}

variable "db_master_username" {
  description = "Master database username; master password is generated and rotated via AWS Secrets Manager."
  type        = string
  default     = "megamart_db_admin"
}

variable "enable_deletion_protection" {
  description = "Prevent accidental deletion of production ALB and RDS database instances."
  type        = bool
  default     = true
}

variable "ops_alert_email_placeholder" {
  description = "Operations email endpoint subscribed to CloudWatch/SNS operational alarms."
  type        = string
  default     = "cloud-ops@megamart.example.my"
}
