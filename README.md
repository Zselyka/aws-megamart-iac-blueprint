# MegaMart Retail AWS Hybrid Cloud IaC Blueprint (`ap-southeast-5`)


<!-- gkh-badges -->
[![CI](https://github.com/Zselyka/aws-megamart-iac-blueprint/actions/workflows/ci.yml/badge.svg)](https://github.com/Zselyka/aws-megamart-iac-blueprint/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Zselyka/aws-megamart-iac-blueprint?style=flat-square&color=1F4E79)](https://github.com/Zselyka/aws-megamart-iac-blueprint/releases) [![License: MIT](https://img.shields.io/badge/License-MIT-374151.svg?style=flat-square)](./LICENSE) ![Terraform](https://img.shields.io/badge/Terraform-%3E%3D1.6%20%7C%20AWS%20ap--southeast--5-7B42BC?style=flat-square) [![Writeup](https://img.shields.io/badge/Case%20Study-khgan.com-1F4E79?style=flat-square)](https://khgan.com/writing/megamart-aws-hybrid-cloud-architecture/)

> **Companion Technical Case Study**: [MegaMart AWS Hybrid Cloud Architecture Writeup](https://khgan.com/writing/megamart-aws-hybrid-cloud-architecture/) · **Security Policy**: [`SECURITY.md`](./SECURITY.md)

Production-grade Terraform Infrastructure-as-Code (IaC) and zero-dependency static security/compliance policy auditor translating the **MegaMart Retail Sdn Bhd** multi-branch hybrid cloud architecture into repeatable, least-privilege AWS infrastructure targeting **AWS Asia Pacific (Malaysia) (`ap-southeast-5`)**.

> **Scope & Sanitization Note**: This repository encodes the **production target blueprint** (`ap-southeast-5`, private application subnets, HTTPS TLS 1.3/1.2 ALB, IMDSv2, KMS encryption, Secrets Manager, Multi-AZ RDS SQL Server, VPC Flow Logs, and AWS Backup). All account identifiers (`<AWS_ACCOUNT_ID>`), ACM certificate ARNs (`<ACM_CERT_ID>`), and branch WAN placeholders (`203.0.113.10`, RFC 5737) are sanitized with zero hardcoded credentials or production secrets.

---

## Repository Structure

```text
aws-megamart-iac-blueprint/
├── README.md                          # Architecture topology, lab parity boundary & validation quickstart
├── scripts/
│   └── validate_aws_blueprint.py      # Zero-dep Python 3 HCL static security & PDPA/PCI compliance auditor
└── terraform/
    ├── versions.tf                    # Terraform >=1.6, AWS ~>5.70, mandatory governance default_tags
    ├── variables.tf                   # ap-southeast-5 residency validation, HA & retention guardrails
    ├── vpc.tf                         # 3-tier Multi-AZ VPC (10.20.0.0/16), NAT HA, VPC Endpoints, Flow Logs, S2S VPN
    ├── security_groups.tf             # Strict 3-tier SG chaining: Internet -> ALB:443 -> App:8080 -> RDS:1433
    ├── alb_asg.tf                     # HTTPS ALB, S3 access logs, IMDSv2 Launch Template, Multi-AZ ASG, CW/SNS
    ├── rds.tf                         # Multi-AZ private encrypted RDS SQL Server, Secrets Manager & AWS Backup
    └── outputs.tf                     # Non-sensitive operational endpoints & governance ARNs
```

---

## Production Hybrid Cloud Layered Architecture (`ap-southeast-5`)

```text
  [15 Malaysian Retail Branches]                       [Web / Retail Operations Clients]
  On-Premises Local POS (Offline-Capable)                           |
                 |                                        HTTPS (TCP 443 · TLS 1.3/1.2)
   Dual Active-Active Site-to-Site IPsec VPN                        |
                 |                                                  v
+================|==================================================|========================+
|  AWS Asia Pacific (Malaysia) — ap-southeast-5 · VPC 10.20.0.0/16 (2 Availability Zones)    |
|                |                                                  |                        |
|  +-------------|---------------------- Tier 1: Public Edge -------|---------------------+  |
|  |             v                                                  v                     |  |
|  |   [Virtual Private Gateway]       [Internet-Facing ALB (ap-southeast-5a / 5b)]       |  |
|  |   (BGP Route Propagation)         - TLS 1.3/1.2 ACM Cert · HTTP:80 -> 301 HTTPS      |  |
|  |                                   - drop_invalid_header_fields · S3 Access Logs      |  |
|  |   [Multi-AZ NAT Gateways (2x)]    SG: alb-sg (Ingress: 443/80 · Egress: app-sg:8080) |  |
|  +--------------------------------------------------------|-----------------------------+  |
|                                                           | TCP 8080 (SG-Chained Only)     |
|  +----------------------------------- Tier 2: Private App |-----------------------------+  |
|  |                                                        v                             |  |
|  |   [EC2 Auto Scaling Group — Min 2 / Desired 2 / Max 4 across 5a & 5b]                |  |
|  |   - Custom Golden .NET/Nginx AMI · IMDSv2 Required (hop=1) · KMS gp3 EBS             |  |
|  |   - ELB /health Check · 60% CPU Target Tracking · Zero SSH/RDP (SSM Only)            |  |
|  |   SG: app-sg (Ingress: alb-sg:8080 · Egress: db-sg:1433, vpce-sg:443)                |  |
|  +----------------------------|----------------------------------|----------------------+  |
|                               | TCP 1433 (SG-Chained Only)       | HTTPS 443 (PrivateLink) |
|  +----- Tier 3: Isolated DB --|-------+     +--------------------|----------------------+  |
|  |                            v       |     |                    v                      |  |
|  |  [Amazon RDS SQL Server Multi-AZ]  |     |  [VPC Interface & Gateway Endpoints]      |  |
|  |  - publicly_accessible = false     |     |  SSM, Secrets Manager, KMS, CW Logs, S3   |  |
|  |  - Isolated RT (No IGW / No NAT)   |     |                                           |  |
|  |  - CMK Storage Encryption + PI     |     |  [Governance, Security & Backup Plane]    |  |
|  |  - Secrets Manager Managed Auth    |     |  - CMK KMS (Auto-Rotation)                |  |
|  |  - >=7d Backups + Deletion Guard   |     |  - VPC Flow Logs (365d) + CW/SNS Alarms   |  |
|  |  SG: db-sg (Ingress: app-sg:1433)  |     |  - AWS Backup Daily Vault + AWS Config    |  |
|  +------------------------------------+     +-------------------------------------------+  |
+============================================================================================+
```

---

## Production (`ap-southeast-5`) vs. AWS Learner Lab (`us-east-1`) Parity Boundary

The team empirically validated the central application path (`ASP.NET Core MVC + EF Core -> ALB -> 2x ASG EC2 -> Private Encrypted RDS SQL Server`) in an **AWS Academy Learner Lab (`us-east-1`)** using synthetic inventory data. Because the academy sandbox enforces regional and IAM boundaries, this Terraform repository intentionally closes the documented production gaps:

| Control Domain | Validated Learner Lab (`us-east-1`) | Production IaC Blueprint (`ap-southeast-5`) |
| :--- | :--- | :--- |
| **AWS Region & Residency** | `us-east-1` (synthetic data only; Malaysia Region blocked in sandbox) | Locked to `ap-southeast-5` via Terraform variable validation for PDPA residency |
| **Edge TLS & ALB Security** | Demonstration HTTP:80 listener; direct EC2 HTTP blocked via SG | HTTPS:443 TLS 1.3/1.2 listener, HTTP:80 301 redirect, invalid header drop, KMS S3 logs |
| **Application Placement** | Public subnets with SG restriction; EC2 health checks (`t2.micro`) | Private multi-AZ subnets (`10.20.11.0/24`, `.12.0/24`), IMDSv2 required, ELB `/health` checks |
| **Database Availability** | Single-AZ SQL Server Express (`db.t3.micro`), 1-day backup, no deletion guard | Multi-AZ SQL Server Standard (`db.m6i.large`), isolated route table, `>=7d` backups, deletion protection |
| **Secrets & Admin Access** | SSM Session Manager via `LabInstanceProfile`; Secrets Manager metadata only | Dedicated least-privilege EC2 IAM role, PrivateLink SSM/Secrets endpoints, RDS-managed Secrets Manager credentials |
| **Hybrid WAN & Governance** | Cloud-side pattern only (no VPN, no Cost Explorer due to `ce:DescribeReport` deny) | VGW + optional dual-tunnel Site-to-Site IPsec VPN, KMS VPC Flow Logs (365d), mandatory `default_tags` |

---

## Validation Quickstart

Run the zero-dependency Python 3 static IaC security and PDPA/PCI compliance auditor:

```bash
# 1. Execute built-in positive and fault-injection self-tests (7 test suites)
python3 scripts/validate_aws_blueprint.py --self-test

# 2. Audit all production Terraform modules in terraform/ (9 compliance checks)
python3 scripts/validate_aws_blueprint.py terraform

# 3. Emit machine-readable JSON output for CI/CD policy gates
python3 scripts/validate_aws_blueprint.py --json terraform
```

If Terraform CLI is installed locally, syntax and formatting can additionally be checked without AWS credentials:

```bash
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
```

### Enforced Compliance Rules (`validate_aws_blueprint.py`)

| Rule ID | Regulatory / Security Alignment | Enforcement Assertion |
| :--- | :--- | :--- |
| `PDPA-REGION-01` | Malaysia PDPA (2024 Amendment) | `aws_region` default & AWS provider locked to `ap-southeast-5` |
| `NET-MULTI-AZ-01` | PCI DSS Req. 1 & Req. 10 | `>=2` AZs, 3-tier subnets (`map_public_ip_on_launch = false`), VPC Flow Logs |
| `SG-ZERO-OPEN-SENSITIVE-01` | PCI DSS Req. 1.2 / Zero Trust | Zero `0.0.0.0/0` or `::/0` ingress on TCP `1433`, `3389`, `22`, or `-1`; TCP `1433` strictly SG-chained |
| `EC2-IMDSV2-01` | AWS Well-Architected Security | `http_tokens = "required"`, hop limit `<=2`, KMS-encrypted EBS, no public app ENI |
| `HA-ASG-ELB-01` | High Availability & TLS Hygiene | ASG `min_size >= 2`, `desired_capacity >= 2`, `ELB` health checks, HTTPS:443 TLS 1.3/1.2 |
| `RDS-PRIVATE-01` | PCI DSS CDE Isolation & HA | `publicly_accessible = false` and `multi_az = true` on every RDS instance |
| `RDS-CRYPTO-BACKUP-01` | PDPA Security Principle & DR | KMS `storage_encrypted = true`, `manage_master_user_password = true`, `>=7d` backups, deletion guard |
| `KMS-S3-GOVERNANCE-01` | Data Protection & Governance | Automatic CMK rotation enabled; S3 Block Public Access (all 4 flags) + SSE-KMS |
| `SECRETS-HYGIENE-01` | Credential Hygiene | Zero hardcoded `password` literals, AWS access keys, SQL connection strings, or raw 12-digit account IDs |
