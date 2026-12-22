# =============================================================================
# Strict Least-Privilege 3-Tier Security Group Chaining
# Traffic Path: Internet/Branch -> ALB (443/80->443) -> App ASG (8080) -> RDS (1433)
# Zero 0.0.0.0/0 ingress on ports 1433, 3389, or 22; zero direct EC2/DB exposure.
# =============================================================================

# -----------------------------------------------------------------------------
# Tier 1: Application Load Balancer Security Group
# -----------------------------------------------------------------------------
resource "aws_security_group" "alb" {
  name        = "${var.project_name}-${var.environment}-alb-sg"
  description = "Internet-facing ALB security group permitting TLS 443 and HTTP-to-HTTPS redirect only."
  vpc_id      = aws_vpc.megamart.id

  tags = {
    Name = "${var.project_name}-${var.environment}-alb-sg"
    Tier = "Public-Edge"
  }
}

resource "aws_vpc_security_group_ingress_rule" "alb_https_in" {
  security_group_id = aws_security_group.alb.id
  description       = "Permit HTTPS client and retail-portal traffic to ALB."
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "alb_http_redirect_in" {
  security_group_id = aws_security_group.alb.id
  description       = "Permit HTTP port 80 strictly for permanent 301 redirect to HTTPS 443."
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Forward validated requests exclusively to the private Application ASG Security Group."
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = var.app_port
  to_port                      = var.app_port
  ip_protocol                  = "tcp"
}

# -----------------------------------------------------------------------------
# Tier 2: Private Application Tier Security Group (EC2 ASG)
# Administration is strictly credential-less via AWS Systems Manager Session Manager.
# -----------------------------------------------------------------------------
resource "aws_security_group" "app" {
  name        = "${var.project_name}-${var.environment}-app-sg"
  description = "Private ASP.NET Core application tier accepting traffic solely from the ALB SG."
  vpc_id      = aws_vpc.megamart.id

  tags = {
    Name = "${var.project_name}-${var.environment}-app-sg"
    Tier = "Private-Application"
  }
}

resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.app.id
  description                  = "Accept proxied application traffic strictly from the ALB Security Group."
  referenced_security_group_id = aws_security_group.alb.id
  from_port                    = var.app_port
  to_port                      = var.app_port
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "app_to_db" {
  security_group_id            = aws_security_group.app.id
  description                  = "Allow TLS-encrypted TDS traffic (TCP 1433) strictly to the Database Security Group."
  referenced_security_group_id = aws_security_group.db.id
  from_port                    = 1433
  to_port                      = 1433
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "app_to_vpce" {
  security_group_id            = aws_security_group.app.id
  description                  = "Allow HTTPS 443 to VPC Interface Endpoints (SSM, Secrets Manager, KMS, CloudWatch)."
  referenced_security_group_id = aws_security_group.vpce.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "app_https_patch_egress" {
  security_group_id = aws_security_group.app.id
  description       = "Allow outbound HTTPS 443 via NAT Gateway for OS security patches and AWS S3 gateway endpoints."
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# -----------------------------------------------------------------------------
# Tier 3: Isolated Database Tier Security Group (Amazon RDS for SQL Server)
# -----------------------------------------------------------------------------
resource "aws_security_group" "db" {
  name        = "${var.project_name}-${var.environment}-db-sg"
  description = "Isolated SQL Server database security group permitting TCP 1433 exclusively from App SG."
  vpc_id      = aws_vpc.megamart.id

  tags = {
    Name = "${var.project_name}-${var.environment}-db-sg"
    Tier = "Isolated-Database"
  }
}

resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
  security_group_id            = aws_security_group.db.id
  description                  = "Permit SQL Server TDS (TCP 1433) exclusively from the Application ASG Security Group."
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 1433
  to_port                      = 1433
  ip_protocol                  = "tcp"
}

# -----------------------------------------------------------------------------
# Supporting Security Group: VPC Interface Endpoints (PrivateLink)
# -----------------------------------------------------------------------------
resource "aws_security_group" "vpce" {
  name        = "${var.project_name}-${var.environment}-vpce-sg"
  description = "PrivateLink endpoint security group allowing HTTPS 443 strictly from Private Application Tier."
  vpc_id      = aws_vpc.megamart.id

  tags = {
    Name = "${var.project_name}-${var.environment}-vpce-sg"
    Tier = "Private-Endpoints"
  }
}

resource "aws_vpc_security_group_ingress_rule" "vpce_from_app" {
  security_group_id            = aws_security_group.vpce.id
  description                  = "Accept PrivateLink API requests (SSM, Secrets Manager, KMS, Logs) solely from App SG."
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
}
