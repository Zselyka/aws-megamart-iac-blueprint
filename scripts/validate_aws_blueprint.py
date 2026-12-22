#!/usr/bin/env python3
"""
MegaMart AWS Hybrid Cloud IaC Security & PDPA/PCI DSS Compliance Auditor.

Zero-dependency Python 3 static policy engine for Terraform (*.tf) blueprints.
Validates Malaysian PDPA (2024 Amendment) data residency, PCI DSS v4.0.1 network
segmentation and encryption controls, IMDSv2 enforcement, multi-AZ HA, and
secrets hygiene. Includes a built-in `--self-test` suite verifying both compliant
and intentionally insecure Terraform fixtures.

Usage:
    python3 scripts/validate_aws_blueprint.py --self-test
    python3 scripts/validate_aws_blueprint.py terraform
    python3 scripts/validate_aws_blueprint.py --json terraform
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


SENSITIVE_PORTS = (22, 1433, 3389)
PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}


@dataclass
class CheckResult:
    rule_id: str
    title: str
    passed: bool
    details: list[str] = field(default_factory=list)


@dataclass
class HclBlock:
    kind: str
    labels: list[str]
    body: str
    source_file: str


def strip_hcl_comments(text: str) -> str:
    """Remove HCL line (#, //) and block (/* ... */) comments while preserving quoted strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def extract_blocks(text: str, source_file: str) -> list[HclBlock]:
    """Extract top-level brace-balanced HCL blocks (resource, variable, provider, etc.)."""
    blocks: list[HclBlock] = []
    header_re = re.compile(
        r"(?m)^\s*(resource|data|variable|provider|output|terraform|locals|module)"
        r"((?:\s+\"[^\"]+\")*)\s*\{"
    )
    pos = 0
    n = len(text)
    while pos < n:
        m = header_re.search(text, pos)
        if not m:
            break
        kind = m.group(1)
        labels = re.findall(r'"([^"]+)"', m.group(2))
        brace_start = m.end() - 1
        depth = 0
        in_str = False
        i = brace_start
        while i < n:
            c = text[i]
            if in_str:
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        body = text[brace_start + 1 : i]
                        blocks.append(HclBlock(kind, labels, body, source_file))
                        pos = i + 1
                        break
            i += 1
        else:
            break
    return blocks


def extract_nested_blocks(body: str, block_name: str) -> list[str]:
    """Extract brace-balanced nested blocks with a given name inside an HCL block body."""
    results: list[str] = []
    pat = re.compile(rf"(?m)^\s*{re.escape(block_name)}\s*\{{")
    pos = 0
    n = len(body)
    while pos < n:
        m = pat.search(body, pos)
        if not m:
            break
        i = m.end() - 1
        depth = 0
        in_str = False
        while i < n:
            c = body[i]
            if in_str:
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        results.append(body[m.end() : i])
                        pos = i + 1
                        break
            i += 1
        else:
            break
    return results


def parse_hcl_value(raw: str, var_defaults: dict[str, Any]) -> Any:
    """Resolve scalar/list HCL expressions, dereferencing var.<name> defaults."""
    val = raw.strip()
    if val.startswith("var."):
        vname = val[4:].strip()
        return var_defaults.get(vname, val)
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith('"') and val.endswith('"'):
        return val[1:-1]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        items = re.findall(r'"([^"]+)"|([^,\s]+)', inner)
        parsed = []
        for q, bare in items:
            token = f'"{q}"' if q else bare
            parsed.append(parse_hcl_value(token, var_defaults))
        return parsed
    return val


def get_attr(body: str, attr_name: str, var_defaults: dict[str, Any]) -> Any:
    """Read an attribute assignment from an HCL block body."""
    m = re.search(rf"(?m)^\s*{re.escape(attr_name)}\s*=\s*(.+)$", body)
    if not m:
        return None
    raw = m.group(1).strip()
    # Handle multiline list assignments
    if raw.startswith("[") and "]" not in raw:
        start = m.start(1)
        end = body.find("]", start)
        if end != -1:
            raw = body[start : end + 1]
    return parse_hcl_value(raw, var_defaults)


def load_var_defaults(blocks: list[HclBlock]) -> dict[str, Any]:
    defaults: dict[str, Any] = {}
    for b in blocks:
        if b.kind == "variable" and b.labels:
            val = get_attr(b.body, "default", {})
            if val is not None:
                defaults[b.labels[0]] = val
    return defaults


def port_range_includes(from_port: Any, to_port: Any, proto: Any, target: int) -> bool:
    proto_str = str(proto).lower() if proto is not None else ""
    if proto_str in {"-1", "all"}:
        return True
    try:
        fp = int(from_port)
        tp = int(to_port)
    except (TypeError, ValueError):
        return False
    if fp == 0 and tp == 0:
        return True
    return fp <= target <= tp


def audit_directory(tf_dir: Path) -> list[CheckResult]:
    tf_files = sorted(tf_dir.glob("*.tf"))
    if not tf_files:
        return [
            CheckResult(
                rule_id="INIT-FILES-01",
                title="Terraform source files present",
                passed=False,
                details=[f"No *.tf files found in {tf_dir}"],
            )
        ]

    raw_texts: dict[str, str] = {}
    all_blocks: list[HclBlock] = []
    for f in tf_files:
        clean = strip_hcl_comments(f.read_text(encoding="utf-8"))
        raw_texts[f.name] = clean
        all_blocks.extend(extract_blocks(clean, f.name))

    var_defaults = load_var_defaults(all_blocks)
    resources = [b for b in all_blocks if b.kind == "resource" and len(b.labels) >= 2]
    providers = [b for b in all_blocks if b.kind == "provider" and b.labels]

    def res_of(rtype: str) -> list[HclBlock]:
        return [r for r in resources if r.labels[0] == rtype]

    results: list[CheckResult] = []

    # -------------------------------------------------------------------------
    # 1. PDPA-REGION-01: Malaysia Region Residency (ap-southeast-5)
    # -------------------------------------------------------------------------
    region_errs: list[str] = []
    aws_region_default = var_defaults.get("aws_region")
    if aws_region_default != "ap-southeast-5":
        region_errs.append(
            f"variable 'aws_region' default is {aws_region_default!r}; expected 'ap-southeast-5'."
        )
    aws_providers = [p for p in providers if p.labels[0] == "aws"]
    if not aws_providers:
        region_errs.append("Missing provider \"aws\" block.")
    for p in aws_providers:
        resolved_region = get_attr(p.body, "region", var_defaults)
        if resolved_region != "ap-southeast-5":
            region_errs.append(
                f"provider 'aws' in {p.source_file} resolves region={resolved_region!r}; expected 'ap-southeast-5'."
            )
    results.append(
        CheckResult(
            rule_id="PDPA-REGION-01",
            title="Malaysian PDPA data residency targets ap-southeast-5",
            passed=not region_errs,
            details=region_errs or ["Default region and AWS provider locked to ap-southeast-5."],
        )
    )

    # -------------------------------------------------------------------------
    # 2. NET-MULTI-AZ-01: Multi-AZ 3-Tier VPC, Non-Public Launch, Flow Logs
    # -------------------------------------------------------------------------
    net_errs: list[str] = []
    azs = var_defaults.get("availability_zones")
    if not isinstance(azs, list) or len(set(azs)) < 2:
        net_errs.append("variable 'availability_zones' must define at least 2 distinct Availability Zones.")
    else:
        bad_azs = [z for z in azs if not str(z).startswith("ap-southeast-5")]
        if bad_azs:
            net_errs.append(f"Availability Zones outside ap-southeast-5 detected: {bad_azs}")

    subnets = res_of("aws_subnet")
    if len(subnets) < 3:
        net_errs.append(
            f"Expected at least 3 subnet tiers (public, app_private, db_isolated); found {len(subnets)} aws_subnet blocks."
        )
    for s in subnets:
        if get_attr(s.body, "map_public_ip_on_launch", var_defaults) is True:
            net_errs.append(
                f"aws_subnet.{s.labels[1]} ({s.source_file}) enables map_public_ip_on_launch = true."
            )

    if not res_of("aws_flow_log"):
        net_errs.append("Missing aws_flow_log resource for PCI DSS Req. 10 network auditability.")

    results.append(
        CheckResult(
            rule_id="NET-MULTI-AZ-01",
            title="Multi-AZ 3-tier subnet segmentation & VPC Flow Logs",
            passed=not net_errs,
            details=net_errs or [f"Verified {len(subnets)} tiered subnet blocks across {azs} with VPC Flow Logs."],
        )
    )

    # -------------------------------------------------------------------------
    # 3. SG-ZERO-OPEN-SENSITIVE-01: Least-Privilege SG Chaining & No Open 1433/3389/22
    # -------------------------------------------------------------------------
    sg_errs: list[str] = []
    db_sg_chained_1433 = False

    def inspect_ingress_rule(
        label: str,
        cidrs: list[str],
        from_port: Any,
        to_port: Any,
        proto: Any,
        has_sg_ref: bool,
    ) -> None:
        nonlocal db_sg_chained_1433
        public_hits = [c for c in cidrs if c in PUBLIC_CIDRS]
        if public_hits:
            for port in SENSITIVE_PORTS:
                if port_range_includes(from_port, to_port, proto, port):
                    sg_errs.append(
                        f"{label} allows public CIDR {public_hits} on sensitive port {port} "
                        f"(from={from_port}, to={to_port}, proto={proto})."
                    )
            if str(proto).lower() in {"-1", "all"}:
                sg_errs.append(f"{label} allows wildcard protocol {proto!r} from public CIDR {public_hits}.")

        if port_range_includes(from_port, to_port, proto, 1433) and str(proto).lower() not in {"-1", "all"}:
            if cidrs:
                sg_errs.append(
                    f"{label} exposes SQL Server port 1433 via CIDR {cidrs} instead of SG-to-SG chaining."
                )
            elif has_sg_ref:
                db_sg_chained_1433 = True

    # Modern aws_vpc_security_group_ingress_rule resources
    for rule in res_of("aws_vpc_security_group_ingress_rule"):
        lbl = f"aws_vpc_security_group_ingress_rule.{rule.labels[1]} ({rule.source_file})"
        cidrs: list[str] = []
        for k in ("cidr_ipv4", "cidr_ipv6"):
            v = get_attr(rule.body, k, var_defaults)
            if isinstance(v, str):
                cidrs.append(v)
        fp = get_attr(rule.body, "from_port", var_defaults)
        tp = get_attr(rule.body, "to_port", var_defaults)
        proto = get_attr(rule.body, "ip_protocol", var_defaults)
        has_sg_ref = get_attr(rule.body, "referenced_security_group_id", var_defaults) is not None
        inspect_ingress_rule(lbl, cidrs, fp, tp, proto, has_sg_ref)

    # Classic aws_security_group_rule resources
    for rule in res_of("aws_security_group_rule"):
        if get_attr(rule.body, "type", var_defaults) != "ingress":
            continue
        lbl = f"aws_security_group_rule.{rule.labels[1]} ({rule.source_file})"
        cidrs = []
        for k in ("cidr_blocks", "ipv6_cidr_blocks"):
            v = get_attr(rule.body, k, var_defaults)
            if isinstance(v, list):
                cidrs.extend(str(x) for x in v)
        fp = get_attr(rule.body, "from_port", var_defaults)
        tp = get_attr(rule.body, "to_port", var_defaults)
        proto = get_attr(rule.body, "protocol", var_defaults)
        has_sg_ref = get_attr(rule.body, "source_security_group_id", var_defaults) is not None
        inspect_ingress_rule(lbl, cidrs, fp, tp, proto, has_sg_ref)

    # Inline ingress blocks inside aws_security_group
    for sg in res_of("aws_security_group"):
        for idx, ibody in enumerate(extract_nested_blocks(sg.body, "ingress")):
            lbl = f"aws_security_group.{sg.labels[1]}.ingress[{idx}] ({sg.source_file})"
            cidrs = []
            for k in ("cidr_blocks", "ipv6_cidr_blocks"):
                v = get_attr(ibody, k, var_defaults)
                if isinstance(v, list):
                    cidrs.extend(str(x) for x in v)
            fp = get_attr(ibody, "from_port", var_defaults)
            tp = get_attr(ibody, "to_port", var_defaults)
            proto = get_attr(ibody, "protocol", var_defaults)
            sg_list = get_attr(ibody, "security_groups", var_defaults)
            has_sg_ref = isinstance(sg_list, list) and len(sg_list) > 0
            inspect_ingress_rule(lbl, cidrs, fp, tp, proto, has_sg_ref)

    if not db_sg_chained_1433:
        sg_errs.append("Missing least-privilege SG-to-SG ingress rule chaining App SG -> DB SG on TCP 1433.")

    results.append(
        CheckResult(
            rule_id="SG-ZERO-OPEN-SENSITIVE-01",
            title="Zero 0.0.0.0/0 ingress on 1433/3389/22 & strict SG-chained DB tier",
            passed=not sg_errs,
            details=sg_errs or ["Zero open admin/DB ingress rules; TCP 1433 restricted strictly by source SG."],
        )
    )

    # -------------------------------------------------------------------------
    # 4. EC2-IMDSV2-01: Launch Template IMDSv2, Encrypted EBS, Private ENI
    # -------------------------------------------------------------------------
    lt_errs: list[str] = []
    lts = res_of("aws_launch_template")
    if not lts:
        lt_errs.append("Missing aws_launch_template resource.")
    for lt in lts:
        lbl = f"aws_launch_template.{lt.labels[1]} ({lt.source_file})"
        meta_blocks = extract_nested_blocks(lt.body, "metadata_options")
        if not meta_blocks:
            lt_errs.append(f"{lbl} omits metadata_options (IMDSv2 not enforced).")
        else:
            mb = meta_blocks[0]
            if get_attr(mb, "http_tokens", var_defaults) != "required":
                lt_errs.append(f"{lbl} must set metadata_options.http_tokens = 'required' (IMDSv2).")
            hop = get_attr(mb, "http_put_response_hop_limit", var_defaults)
            if not isinstance(hop, int) or hop > 2:
                lt_errs.append(f"{lbl} metadata_options.http_put_response_hop_limit should be <= 2 (got {hop!r}).")

        ebs_blocks = extract_nested_blocks(lt.body, "ebs")
        if not ebs_blocks:
            lt_errs.append(f"{lbl} missing block_device_mappings.ebs volume definition.")
        for eb in ebs_blocks:
            if get_attr(eb, "encrypted", var_defaults) is not True:
                lt_errs.append(f"{lbl} EBS volume must set encrypted = true.")
            if get_attr(eb, "kms_key_id", var_defaults) is None:
                lt_errs.append(f"{lbl} EBS volume should specify kms_key_id.")

        for ni in extract_nested_blocks(lt.body, "network_interfaces"):
            if get_attr(ni, "associate_public_ip_address", var_defaults) is True:
                lt_errs.append(f"{lbl} sets associate_public_ip_address = true on application nodes.")

    results.append(
        CheckResult(
            rule_id="EC2-IMDSV2-01",
            title="EC2 Launch Template enforces IMDSv2, KMS-encrypted EBS & private ENI",
            passed=not lt_errs,
            details=lt_errs or [f"Verified {len(lts)} launch template(s) enforcing IMDSv2 and encrypted EBS."],
        )
    )

    # -------------------------------------------------------------------------
    # 5. HA-ASG-ELB-01: Multi-AZ ASG Capacity + HTTPS TLS 1.3/1.2 ALB
    # -------------------------------------------------------------------------
    ha_errs: list[str] = []
    asgs = res_of("aws_autoscaling_group")
    if not asgs:
        ha_errs.append("Missing aws_autoscaling_group resource.")
    for asg in asgs:
        lbl = f"aws_autoscaling_group.{asg.labels[1]} ({asg.source_file})"
        min_sz = get_attr(asg.body, "min_size", var_defaults)
        des_sz = get_attr(asg.body, "desired_capacity", var_defaults)
        hc = get_attr(asg.body, "health_check_type", var_defaults)
        if not isinstance(min_sz, int) or min_sz < 2:
            ha_errs.append(f"{lbl} min_size={min_sz!r}; expected >= 2 for Multi-AZ HA.")
        if not isinstance(des_sz, int) or des_sz < 2:
            ha_errs.append(f"{lbl} desired_capacity={des_sz!r}; expected >= 2.")
        if hc != "ELB":
            ha_errs.append(f"{lbl} health_check_type={hc!r}; expected 'ELB' for application-aware /health checks.")

    lbs = res_of("aws_lb")
    if not lbs:
        ha_errs.append("Missing aws_lb resource.")
    for lb in lbs:
        lbl = f"aws_lb.{lb.labels[1]} ({lb.source_file})"
        if get_attr(lb.body, "drop_invalid_header_fields", var_defaults) is not True:
            ha_errs.append(f"{lbl} must set drop_invalid_header_fields = true.")
        if get_attr(lb.body, "enable_deletion_protection", var_defaults) is not True:
            ha_errs.append(f"{lbl} must set enable_deletion_protection = true.")

    https_listeners = [
        l
        for l in res_of("aws_lb_listener")
        if get_attr(l.body, "protocol", var_defaults) == "HTTPS"
        and get_attr(l.body, "port", var_defaults) == 443
    ]
    if not https_listeners:
        ha_errs.append("Missing HTTPS:443 aws_lb_listener for TLS termination.")
    for l in https_listeners:
        policy = str(get_attr(l.body, "ssl_policy", var_defaults) or "")
        if "TLS13" not in policy and "TLS-1-2" not in policy:
            ha_errs.append(f"aws_lb_listener.{l.labels[1]} uses weak/missing ssl_policy={policy!r}.")

    results.append(
        CheckResult(
            rule_id="HA-ASG-ELB-01",
            title="Multi-AZ ASG (>=2 nodes, ELB health checks) & HTTPS TLS 1.3/1.2 ALB",
            passed=not ha_errs,
            details=ha_errs or ["Verified Multi-AZ ASG (>=2 nodes, ELB checks) behind hardened HTTPS:443 ALB."],
        )
    )

    # -------------------------------------------------------------------------
    # 6. RDS-PRIVATE-01: Private Non-Public Multi-AZ RDS
    # -------------------------------------------------------------------------
    rds_priv_errs: list[str] = []
    dbs = res_of("aws_db_instance")
    if not dbs:
        rds_priv_errs.append("Missing aws_db_instance resource.")
    for db in dbs:
        lbl = f"aws_db_instance.{db.labels[1]} ({db.source_file})"
        if get_attr(db.body, "publicly_accessible", var_defaults) is not False:
            rds_priv_errs.append(f"{lbl} must explicitly set publicly_accessible = false.")
        if get_attr(db.body, "multi_az", var_defaults) is not True:
            rds_priv_errs.append(f"{lbl} must set multi_az = true for synchronous standby failover.")

    results.append(
        CheckResult(
            rule_id="RDS-PRIVATE-01",
            title="Amazon RDS SQL Server enforces publicly_accessible = false & Multi-AZ",
            passed=not rds_priv_errs,
            details=rds_priv_errs or [f"Verified {len(dbs)} private Multi-AZ RDS instance(s)."],
        )
    )

    # -------------------------------------------------------------------------
    # 7. RDS-CRYPTO-BACKUP-01: RDS KMS Encryption, Secrets Manager, Backups & Safeguards
    # -------------------------------------------------------------------------
    rds_sec_errs: list[str] = []
    for db in dbs:
        lbl = f"aws_db_instance.{db.labels[1]} ({db.source_file})"
        if get_attr(db.body, "storage_encrypted", var_defaults) is not True:
            rds_sec_errs.append(f"{lbl} must set storage_encrypted = true.")
        if get_attr(db.body, "kms_key_id", var_defaults) is None:
            rds_sec_errs.append(f"{lbl} must specify a KMS key (kms_key_id).")
        ret = get_attr(db.body, "backup_retention_period", var_defaults)
        if not isinstance(ret, int) or ret < 7:
            rds_sec_errs.append(f"{lbl} backup_retention_period={ret!r}; expected >= 7 days.")
        if get_attr(db.body, "deletion_protection", var_defaults) is not True:
            rds_sec_errs.append(f"{lbl} must set deletion_protection = true.")
        if get_attr(db.body, "skip_final_snapshot", var_defaults) is not False:
            rds_sec_errs.append(f"{lbl} must set skip_final_snapshot = false.")
        if get_attr(db.body, "manage_master_user_password", var_defaults) is not True:
            rds_sec_errs.append(f"{lbl} must integrate AWS Secrets Manager via manage_master_user_password = true.")
        if get_attr(db.body, "password", var_defaults) is not None:
            rds_sec_errs.append(f"{lbl} defines static 'password' attribute instead of Secrets Manager.")

    results.append(
        CheckResult(
            rule_id="RDS-CRYPTO-BACKUP-01",
            title="RDS KMS storage encryption, Secrets Manager credentials & >=7d backups",
            passed=not rds_sec_errs,
            details=rds_sec_errs or ["Verified KMS encryption, Secrets Manager password management, and >=7d backups."],
        )
    )

    # -------------------------------------------------------------------------
    # 8. KMS-S3-GOVERNANCE-01: KMS Rotation & S3 Public Access Block + Encryption
    # -------------------------------------------------------------------------
    gov_errs: list[str] = []
    kms_keys = res_of("aws_kms_key")
    if not kms_keys:
        gov_errs.append("Missing Customer Managed aws_kms_key resource.")
    for k in kms_keys:
        if get_attr(k.body, "enable_key_rotation", var_defaults) is not True:
            gov_errs.append(f"aws_kms_key.{k.labels[1]} ({k.source_file}) must enable automatic key rotation.")

    s3_buckets = res_of("aws_s3_bucket")
    pabs = res_of("aws_s3_bucket_public_access_block")
    encs = res_of("aws_s3_bucket_server_side_encryption_configuration")
    for b in s3_buckets:
        bref = f"aws_s3_bucket.{b.labels[1]}.id"
        matching_pabs = [p for p in pabs if bref in p.body]
        if not matching_pabs:
            gov_errs.append(f"aws_s3_bucket.{b.labels[1]} lacks aws_s3_bucket_public_access_block.")
        else:
            for flag in (
                "block_public_acls",
                "block_public_policy",
                "ignore_public_acls",
                "restrict_public_buckets",
            ):
                if get_attr(matching_pabs[0].body, flag, var_defaults) is not True:
                    gov_errs.append(f"aws_s3_bucket.{b.labels[1]} public access block missing {flag} = true.")
        if not any(bref in e.body for e in encs):
            gov_errs.append(f"aws_s3_bucket.{b.labels[1]} lacks server-side encryption configuration.")

    results.append(
        CheckResult(
            rule_id="KMS-S3-GOVERNANCE-01",
            title="KMS automatic key rotation & S3 non-public encryption guardrails",
            passed=not gov_errs,
            details=gov_errs or ["Verified KMS rotation and S3 Block Public Access + KMS encryption."],
        )
    )

    # -------------------------------------------------------------------------
    # 9. SECRETS-HYGIENE-01: Zero Hardcoded Secrets, Access Keys, or Real Account IDs
    # -------------------------------------------------------------------------
    sec_errs: list[str] = []
    for fname, txt in raw_texts.items():
        if re.search(r'(?m)^\s*password\s*=\s*"[^"]+"', txt):
            sec_errs.append(f"{fname}: hardcoded plaintext 'password' literal detected.")
        if re.search(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", txt):
            sec_errs.append(f"{fname}: potential AWS Access Key ID detected.")
        if re.search(r"arn:aws:[^:]*:[^:]*:\d{12}:", txt):
            sec_errs.append(f"{fname}: real 12-digit AWS account ID detected in ARN (use <AWS_ACCOUNT_ID>).")
        if re.search(r'(?i)(?:;|")[^"\n]*\b(?:Password|Pwd)\s*=\s*[^;"\n]{3,}', txt):
            sec_errs.append(f"{fname}: inline database password connection string detected.")

    results.append(
        CheckResult(
            rule_id="SECRETS-HYGIENE-01",
            title="Zero hardcoded passwords, access keys, or real AWS account IDs",
            passed=not sec_errs,
            details=sec_errs or ["Clean static secret scan across all Terraform files."],
        )
    )

    return results


# =============================================================================
# Built-in Self-Test Harness (Positive & Intentional Fault-Injection Fixtures)
# =============================================================================

COMPLIANT_FIXTURE = """
variable "aws_region" {
  default = "ap-southeast-5"
}
variable "availability_zones" {
  default = ["ap-southeast-5a", "ap-southeast-5b"]
}
provider "aws" {
  region = var.aws_region
}
resource "aws_kms_key" "cmk" {
  enable_key_rotation = true
}
resource "aws_vpc" "main" {
  cidr_block = "10.20.0.0/16"
}
resource "aws_subnet" "pub" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.20.1.0/24"
  map_public_ip_on_launch = false
}
resource "aws_subnet" "app" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.20.11.0/24"
  map_public_ip_on_launch = false
}
resource "aws_subnet" "db" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.20.21.0/24"
  map_public_ip_on_launch = false
}
resource "aws_flow_log" "main" {
  vpc_id = aws_vpc.main.id
}
resource "aws_security_group" "alb" {
  vpc_id = aws_vpc.main.id
}
resource "aws_security_group" "app" {
  vpc_id = aws_vpc.main.id
}
resource "aws_security_group" "db" {
  vpc_id = aws_vpc.main.id
}
resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  security_group_id = aws_security_group.alb.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}
resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 1433
  to_port                      = 1433
  ip_protocol                  = "tcp"
}
resource "aws_s3_bucket" "logs" {
  bucket = "megamart-logs-fixture"
}
resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
}
resource "aws_lb" "alb" {
  drop_invalid_header_fields = true
  enable_deletion_protection = true
}
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.alb.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
resource "aws_launch_template" "app" {
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  network_interfaces {
    associate_public_ip_address = false
  }
  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      encrypted  = true
      kms_key_id = aws_kms_key.cmk.arn
    }
  }
}
resource "aws_autoscaling_group" "app" {
  min_size          = 2
  desired_capacity  = 2
  health_check_type = "ELB"
}
resource "aws_db_instance" "sql" {
  publicly_accessible         = false
  multi_az                    = true
  storage_encrypted           = true
  kms_key_id                  = aws_kms_key.cmk.arn
  backup_retention_period     = 7
  deletion_protection         = true
  skip_final_snapshot         = false
  manage_master_user_password = true
}
"""


def run_self_test() -> bool:
    cases: list[tuple[str, str, set[str]]] = [
        (
            "Compliant baseline passes all 9 checks",
            COMPLIANT_FIXTURE,
            set(),
        ),
        (
            "Detects out-of-region deployment (us-east-1 instead of ap-southeast-5)",
            COMPLIANT_FIXTURE.replace('default = "ap-southeast-5"', 'default = "us-east-1"'),
            {"PDPA-REGION-01"},
        ),
        (
            "Detects public RDS, Single-AZ, unencrypted storage & hardcoded password",
            COMPLIANT_FIXTURE.replace("publicly_accessible         = false", "publicly_accessible         = true")
            .replace("multi_az                    = true", "multi_az                    = false")
            .replace("storage_encrypted           = true", "storage_encrypted           = false")
            .replace("manage_master_user_password = true", 'password = "InsecureLabPassword!"'),
            {"RDS-PRIVATE-01", "RDS-CRYPTO-BACKUP-01", "SECRETS-HYGIENE-01"},
        ),
        (
            "Detects 0.0.0.0/0 open SQL Server 1433, RDP 3389, and SSH 22 ingress",
            COMPLIANT_FIXTURE
            + """
resource "aws_vpc_security_group_ingress_rule" "bad_sql" {
  security_group_id = aws_security_group.db.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 1433
  to_port           = 1433
  ip_protocol       = "tcp"
}
resource "aws_security_group" "bad_admin" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
            {"SG-ZERO-OPEN-SENSITIVE-01"},
        ),
        (
            "Detects disabled IMDSv2 (http_tokens = optional) & unencrypted EBS",
            COMPLIANT_FIXTURE.replace('http_tokens                 = "required"', 'http_tokens = "optional"').replace(
                "encrypted  = true", "encrypted = false"
            ),
            {"EC2-IMDSV2-01"},
        ),
        (
            "Detects single-node ASG (min_size = 1) & non-ELB health checks",
            COMPLIANT_FIXTURE.replace("min_size          = 2", "min_size = 1").replace(
                'health_check_type = "ELB"', 'health_check_type = "EC2"'
            ),
            {"HA-ASG-ELB-01"},
        ),
        (
            "Detects disabled KMS key rotation & missing S3 public access block",
            COMPLIANT_FIXTURE.replace("enable_key_rotation = true", "enable_key_rotation = false").replace(
                "restrict_public_buckets = true", "restrict_public_buckets = false"
            ),
            {"KMS-S3-GOVERNANCE-01"},
        ),
    ]

    all_ok = True
    print("=== MegaMart AWS IaC Compliance Auditor Self-Test ===")
    for name, snippet, expected_failures in cases:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.tf").write_text(snippet, encoding="utf-8")
            res = audit_directory(Path(tmp))
        actual_failures = {r.rule_id for r in res if not r.passed}
        ok = actual_failures == expected_failures
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name}")
        if not ok:
            all_ok = False
            print(f"       Expected failures: {sorted(expected_failures)}")
            print(f"       Actual failures:   {sorted(actual_failures)}")
    print(f"Self-test result: {'ALL 7 CASES PASSED' if all_ok else 'FAILED'}")
    return all_ok


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static AWS Terraform security & PDPA/PCI DSS compliance auditor for MegaMart."
    )
    parser.add_argument(
        "terraform_dir",
        nargs="?",
        default=None,
        help="Path to Terraform directory (defaults to ../terraform relative to this script).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in positive and fault-injection self-tests.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON audit output.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        ok = run_self_test()
        if args.terraform_dir is None:
            return 0 if ok else 1
        if not ok:
            return 1

    default_tf_dir = Path(__file__).resolve().parent.parent / "terraform"
    target_dir = Path(args.terraform_dir).resolve() if args.terraform_dir else default_tf_dir
    results = audit_directory(target_dir)
    passed_count = sum(1 for r in results if r.passed)
    total_count = len(results)
    all_passed = passed_count == total_count

    if args.json:
        payload = {
            "target_dir": str(target_dir),
            "passed": all_passed,
            "summary": f"{passed_count}/{total_count} checks passed",
            "checks": [asdict(r) for r in results],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"=== MegaMart AWS IaC Compliance Audit: {target_dir} ===")
        for r in results:
            tag = "PASS" if r.passed else "FAIL"
            print(f"[{tag}] {r.rule_id} — {r.title}")
            for d in r.details:
                print(f"       {d}")
        print(f"\nSummary: {passed_count}/{total_count} security & compliance controls PASSED.")

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
