# =============================================================================
# Core KMS Key, Multi-AZ 3-Tier VPC, NAT Gateways, VPC Endpoints, Flow Logs & VPN
# =============================================================================

resource "aws_kms_key" "megamart" {
  description             = "Customer Managed KMS key protecting MegaMart EBS, RDS, S3, Secrets Manager, Backup, and Logs."
  deletion_window_in_days = 30
  enable_key_rotation     = true

  tags = {
    Name = "${var.project_name}-${var.environment}-cmk"
  }
}

resource "aws_kms_alias" "megamart" {
  name          = "alias/${var.project_name}-${var.environment}"
  target_key_id = aws_kms_key.megamart.key_id
}

resource "aws_vpc" "megamart" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "${var.project_name}-${var.environment}-vpc"
  }
}

resource "aws_internet_gateway" "megamart" {
  vpc_id = aws_vpc.megamart.id

  tags = {
    Name = "${var.project_name}-${var.environment}-igw"
  }
}

# -----------------------------------------------------------------------------
# Tier 1: Public Subnets (ALB & NAT Gateways Only; No Auto-Assigned Public IPs)
# -----------------------------------------------------------------------------
resource "aws_subnet" "public" {
  count = length(var.availability_zones)

  vpc_id                  = aws_vpc.megamart.id
  cidr_block              = var.public_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.project_name}-${var.environment}-public-${var.availability_zones[count.index]}"
    Tier = "Public-Edge"
  }
}

# -----------------------------------------------------------------------------
# Tier 2: Private Application Subnets (ASP.NET Core / .NET POS EC2 ASG)
# -----------------------------------------------------------------------------
resource "aws_subnet" "app_private" {
  count = length(var.availability_zones)

  vpc_id                  = aws_vpc.megamart.id
  cidr_block              = var.app_private_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.project_name}-${var.environment}-app-${var.availability_zones[count.index]}"
    Tier = "Private-Application"
  }
}

# -----------------------------------------------------------------------------
# Tier 3: Isolated Database Subnets (Amazon RDS Multi-AZ SQL Server; No Internet)
# -----------------------------------------------------------------------------
resource "aws_subnet" "db_isolated" {
  count = length(var.availability_zones)

  vpc_id                  = aws_vpc.megamart.id
  cidr_block              = var.db_isolated_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.project_name}-${var.environment}-db-${var.availability_zones[count.index]}"
    Tier = "Isolated-Database"
  }
}

# -----------------------------------------------------------------------------
# Redundant Multi-AZ NAT Gateways (One per AZ to Eliminate Cross-AZ Blast Radius)
# -----------------------------------------------------------------------------
resource "aws_eip" "nat" {
  count  = length(var.availability_zones)
  domain = "vpc"

  tags = {
    Name = "${var.project_name}-${var.environment}-nat-eip-${var.availability_zones[count.index]}"
  }
}

resource "aws_nat_gateway" "nat" {
  count = length(var.availability_zones)

  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id

  tags = {
    Name = "${var.project_name}-${var.environment}-nat-${var.availability_zones[count.index]}"
  }

  depends_on = [aws_internet_gateway.megamart]
}

# -----------------------------------------------------------------------------
# Route Tables & Strict Tier Isolation
# -----------------------------------------------------------------------------
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.megamart.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.megamart.id
  }

  tags = {
    Name = "${var.project_name}-${var.environment}-public-rt"
  }
}

resource "aws_route_table_association" "public" {
  count          = length(var.availability_zones)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "app_private" {
  count  = length(var.availability_zones)
  vpc_id = aws_vpc.megamart.id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.nat[count.index].id
  }

  tags = {
    Name = "${var.project_name}-${var.environment}-app-rt-${var.availability_zones[count.index]}"
  }
}

resource "aws_route_table_association" "app_private" {
  count          = length(var.availability_zones)
  subnet_id      = aws_subnet.app_private[count.index].id
  route_table_id = aws_route_table.app_private[count.index].id
}

# Isolated DB Route Table intentionally omits both IGW and NAT routes.
resource "aws_route_table" "db_isolated" {
  vpc_id = aws_vpc.megamart.id

  tags = {
    Name = "${var.project_name}-${var.environment}-db-isolated-rt"
  }
}

resource "aws_route_table_association" "db_isolated" {
  count          = length(var.availability_zones)
  subnet_id      = aws_subnet.db_isolated[count.index].id
  route_table_id = aws_route_table.db_isolated.id
}

# -----------------------------------------------------------------------------
# Private AWS Service Connectivity (Gateway S3 + Interface SSM / Secrets / KMS)
# -----------------------------------------------------------------------------
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.megamart.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = aws_route_table.app_private[*].id

  tags = {
    Name = "${var.project_name}-${var.environment}-vpce-s3"
  }
}

locals {
  interface_vpc_endpoints = toset([
    "ssm",
    "ssmmessages",
    "ec2messages",
    "secretsmanager",
    "kms",
    "logs",
  ])
}

resource "aws_vpc_endpoint" "interface" {
  for_each = local.interface_vpc_endpoints

  vpc_id              = aws_vpc.megamart.id
  service_name        = "com.amazonaws.${var.aws_region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = aws_subnet.app_private[*].id
  security_group_ids  = [aws_security_group.vpce.id]

  tags = {
    Name = "${var.project_name}-${var.environment}-vpce-${each.value}"
  }
}

# -----------------------------------------------------------------------------
# Hybrid Retail Branch Connectivity (Dual Active-Active Site-to-Site IPsec VPN)
# -----------------------------------------------------------------------------
resource "aws_vpn_gateway" "megamart" {
  vpc_id = aws_vpc.megamart.id

  tags = {
    Name = "${var.project_name}-${var.environment}-vgw"
  }
}

resource "aws_vpn_gateway_route_propagation" "app_private" {
  count          = length(var.availability_zones)
  vpn_gateway_id = aws_vpn_gateway.megamart.id
  route_table_id = aws_route_table.app_private[count.index].id
}

resource "aws_customer_gateway" "pilot_branch" {
  count = var.enable_branch_vpn ? 1 : 0

  bgp_asn    = 65000
  ip_address = var.branch_customer_gateway_ip
  type       = "ipsec.1"

  tags = {
    Name = "${var.project_name}-${var.environment}-pilot-branch-cgw"
  }
}

resource "aws_vpn_connection" "pilot_branch" {
  count = var.enable_branch_vpn ? 1 : 0

  vpn_gateway_id      = aws_vpn_gateway.megamart.id
  customer_gateway_id = aws_customer_gateway.pilot_branch[0].id
  type                = "ipsec.1"
  static_routes_only  = false

  tags = {
    Name = "${var.project_name}-${var.environment}-pilot-branch-s2s-vpn"
  }
}

# -----------------------------------------------------------------------------
# Auditable VPC Flow Logs (PCI DSS Req. 10 & PDPA Security Principle)
# -----------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc/${var.project_name}-${var.environment}/flow-logs"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.megamart.arn
}

resource "aws_iam_role" "vpc_flow_logs" {
  name = "${var.project_name}-${var.environment}-vpc-flow-logs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "vpc_flow_logs" {
  name = "${var.project_name}-${var.environment}-vpc-flow-logs-policy"
  role = aws_iam_role.vpc_flow_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams"
      ]
      Resource = "${aws_cloudwatch_log_group.vpc_flow_logs.arn}:*"
    }]
  })
}

resource "aws_flow_log" "vpc" {
  iam_role_arn         = aws_iam_role.vpc_flow_logs.arn
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs.arn
  log_destination_type = "cloud-watch-logs"
  traffic_type         = "ALL"
  vpc_id               = aws_vpc.megamart.id

  tags = {
    Name = "${var.project_name}-${var.environment}-vpc-flow-logs"
  }
}
