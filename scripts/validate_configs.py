"""CI validation script for enterprise-multisite-vyos-vpn.

Checks:
1. Required config files exist and are non-empty (fw-hq, fw-branch, isp-primary, isp-backup).
2. Zero overlapping IPv4 subnets across all lab VLANs, WAN links, and VTI tunnels.
3. Every VyOS Zone-Based Firewall zone has default-action drop and default-log.
4. Global stateful conntrack state-policy is configured on both firewalls.
5. Strong IPsec IKEv2 cryptography (aes256gcm128, sha256, dh-group 19, ikev2, PFS).
6. MSS clamping (1360) is enabled on both vti0 and vti1.
7. BR-GUEST subnet (10.20.50.0/24) is excluded from OSPFv2 advertisements.
8. Remote syslog points to HQ-SRV (10.10.20.10).
9. Python syntax compilation for all scripts/*.py.
10. With --strict: verifies evidence reports, pcap files, tshark logs, and visual assets exist.
"""
import argparse
import ipaddress
import json
import py_compile
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

LAB_SUBNETS = {
    "HQ-USERS": "10.10.10.0/24",
    "HQ-SERVERS": "10.10.20.0/24",
    "HQ-DMZ": "10.10.30.0/24",
    "HQ-MGMT": "10.10.99.0/24",
    "BR-USERS": "10.20.40.0/24",
    "BR-GUEST": "10.20.50.0/24",
    "WAN-HQ-PRI": "203.0.113.0/30",
    "WAN-HQ-BKP": "203.0.113.4/30",
    "WAN-BR-PRI": "198.51.100.0/30",
    "WAN-BR-BKP": "198.51.100.4/30",
    "WAN-INET": "192.0.2.0/24",
    "ISP-TRANSIT": "100.64.0.0/30",
    "VPN-VTI0": "172.31.255.0/30",
    "VPN-VTI1": "172.31.255.4/30",
}

EXPECTED_ZONES = {
    "fw-hq": ["LOCAL", "WAN", "VPN", "USERS", "SERVERS", "DMZ", "MGMT"],
    "fw-branch": ["LOCAL", "WAN", "VPN", "USERS", "GUEST"],
}

REQUIRED_CONFIGS = [
    "configs/fw-hq/config.commands",
    "configs/fw-branch/config.commands",
    "configs/isp-primary/config.txt",
    "configs/isp-backup/config.txt",
]

STRICT_ARTIFACTS = [
    "evidence/security-matrix-report.json",
    "evidence/security-matrix-report.md",
    "evidence/vpn-failover-report.json",
    "evidence/firewall-drop-logs.txt",
    "evidence/pcap/wan-primary-ipsec-esp.pcap",
    "evidence/pcap/wan-backup-failover-esp.pcap",
    "evidence/pcap/hq-trunk-8021q.pcap",
    "evidence/pcap/wan-nat-dnat.pcap",
    "evidence/tshark/wan-primary-ipsec-esp.txt",
    "evidence/tshark/hq-trunk-8021q.txt",
    "docs/assets/banner.svg",
    "docs/assets/topology.svg",
    "docs/assets/security-matrix.png",
    "docs/assets/wireshark-esp-proof.png",
    "docs/assets/wireshark-8021q-proof.png",
    "docs/assets/vpn-failover.png",
]


def check_subnets(errors: list[str]):
    nets = [(name, ipaddress.ip_network(cidr, strict=True)) for name, cidr in LAB_SUBNETS.items()]
    for i in range(len(nets)):
        for j in range(i + 1, len(nets)):
            n1, a = nets[i]
            n2, b = nets[j]
            if a.overlaps(b):
                errors.append(f"Subnet overlap detected: {n1} ({a}) overlaps {n2} ({b})")


def check_vyos(fw: str, require_ipsec: bool, errors: list[str]):
    cfg_path = ROOT / "configs" / fw / "config.commands"
    if not cfg_path.exists():
        errors.append(f"Missing VyOS config: {cfg_path.relative_to(ROOT)}")
        return
    text = cfg_path.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        errors.append(f"Empty VyOS config: {cfg_path.relative_to(ROOT)}")
        return

    # Global stateful conntrack
    for state, action in [("established", "accept"), ("related", "accept"), ("invalid", "drop")]:
        if not re.search(rf"global-options state-policy {state} action '?{action}'?", text):
            errors.append(f"[{fw}] Missing global state-policy: {state} -> {action}")

    # Zone-Based Firewall default-action drop + default-log
    for zone in EXPECTED_ZONES[fw]:
        if not re.search(rf"set firewall zone {zone} default-action '?drop'?", text):
            errors.append(f"[{fw}] Zone {zone} missing default-action drop")
        if not re.search(rf"set firewall zone {zone} default-log", text):
            errors.append(f"[{fw}] Zone {zone} missing default-log")

    # Remote syslog -> HQ-SRV
    if "10.10.20.10" not in text or "syslog" not in text:
        errors.append(f"[{fw}] Missing remote syslog forwarding to 10.10.20.10")

    # BR-GUEST must never appear in OSPF
    if re.search(r"set protocols ospf .*(10\.20\.50\.0/24|eth1\.50)", text):
        errors.append(f"[{fw}] SECURITY VIOLATION: BR-GUEST (10.20.50.0/24 / eth1.50) is advertised in OSPF!")

    # Optional IPsec/OSPF/BFD checks (enabled once IPsec phase is committed)
    if require_ipsec or "set vpn ipsec" in text:
        must_patterns = [
            (r"key-exchange '?ikev2'?", "IKEv2 key-exchange"),
            (r"encryption '?aes256gcm128'?", "AES-256-GCM encryption"),
            (r"hash '?sha256'?", "SHA-256 hash"),
            (r"dh-group '?19'?", "DH Group 19"),
            (r"pfs '?dh-group19'?", "PFS dh-group19"),
            (r"vti bind '?vti0'?", "VTI bind vti0"),
            (r"vti bind '?vti1'?", "VTI bind vti1"),
            (r"adjust-mss '?1360'?", "TCP MSS clamping 1360"),
            (r"set protocols ospf .*passive-interface '?default'?", "OSPF passive-interface default"),
            (r"set protocols ospf interface vti0 .*bfd", "BFD enabled on vti0"),
            (r"set protocols ospf interface vti1 .*bfd", "BFD enabled on vti1"),
        ]
        for pat, desc in must_patterns:
            if not re.search(pat, text):
                errors.append(f"[{fw}] Missing IPsec/OSPF/BFD requirement: {desc}")

        # Ensure vti0 cost (10) < vti1 cost (100)
        m0 = re.search(r"set protocols ospf interface vti0 cost '?(\d+)'?", text)
        m1 = re.search(r"set protocols ospf interface vti1 cost '?(\d+)'?", text)
        if not (m0 and m1 and int(m0.group(1)) < int(m1.group(1))):
            errors.append(f"[{fw}] OSPF cost engineering invalid (expected vti0 cost < vti1 cost)")

    # Ensure SNAT masquerade exists
    if not re.search(r"set nat source rule \d+ translation address '?masquerade'?", text):
        errors.append(f"[{fw}] Missing SNAT masquerade rule")

    # Ensure HQ has DNAT to DMZ
    if fw == "fw-hq":
        if not re.search(r"set nat destination rule \d+ translation address '?10\.10\.30\.10'?", text):
            errors.append(f"[{fw}] Missing DNAT rule translating to HQ-DMZ (10.10.30.10)")

    # Ensure plaintext weak algorithms are not used
    for weak in ["aes128'", "3des", "md5", "sha1'"]:
        if weak in text.lower():
            errors.append(f"[{fw}] Weak cryptographic token found: {weak}")


def check_python_syntax(errors: list[str]):
    for py_file in sorted((ROOT / "scripts").glob("*.py")):
        try:
            py_compile.compile(str(py_file), doraise=True)
        except py_compile.PyCompileError as exc:
            errors.append(f"Python syntax error in {py_file.name}: {exc}")


def check_strict_artifacts(errors: list[str]):
    for rel in STRICT_ARTIFACTS:
        p = ROOT / rel
        if not p.exists() or p.stat().st_size == 0:
            errors.append(f"Missing or empty artifact: {rel}")

    rep_path = ROOT / "evidence/security-matrix-report.json"
    if rep_path.exists():
        data = json.loads(rep_path.read_text(encoding="utf-8"))
        total = data.get("summary", {}).get("total", 0)
        passed = data.get("summary", {}).get("passed", 0)
        if total < 20 or passed != total:
            errors.append(f"Security matrix report incomplete: {passed}/{total} passed (expected >=20 and 100%)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--strict", action="store_true", help="Also require IPsec configs, pcaps, reports, and visuals")
    args = parser.parse_args()

    errors: list[str] = []
    check_subnets(errors)

    for rel in REQUIRED_CONFIGS:
        p = ROOT / rel
        if not p.exists() or p.stat().st_size == 0:
            errors.append(f"Missing or empty required config: {rel}")

    check_vyos("fw-hq", require_ipsec=args.strict, errors=errors)
    check_vyos("fw-branch", require_ipsec=args.strict, errors=errors)
    check_python_syntax(errors)

    if args.strict:
        check_strict_artifacts(errors)

    if errors:
        print(f"VALIDATION FAILED ({len(errors)} issue(s)):")
        for err in errors:
            print(f"  - {err}")
        sys.exit(1)

    mode = "strict" if args.strict else "base"
    print(f"VALIDATION PASSED ({mode} mode): subnets, VyOS ZBF/NAT/Syslog/IPsec rules, and Python scripts OK.")


if __name__ == "__main__":
    main()
