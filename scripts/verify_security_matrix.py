"""Automated 20-case security matrix verification against the live GNS3 multisite-vyos-vpn lab.

Runs real probes from the Alpine Linux hosts via SSH -> docker exec, collects VyOS operational
outputs (IPsec SA, OSPF neighbors, BFD peers, firewall statistics), and reads the remote syslog
drop collector (/var/log/fw-drops.log) on HQ-SRV.

Outputs:
  - evidence/security-matrix-report.json
  - evidence/security-matrix-report.md
  - evidence/firewall-drop-logs.txt
  - evidence/vyos-operational-state.txt
"""
import datetime
import json
import re
import socket
import sys
import time
from pathlib import Path
import paramiko

VM_HOST = "192.168.88.128"
VM_USER = "gns3"
VM_PASS = "gns3"
ROOT = Path(__file__).resolve().parent.parent
META_PATH = ROOT / "evidence" / "topology-meta.json"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\r")


def docker_exec(ssh: paramiko.SSHClient, container_name: str, cmd: str, timeout: int = 30) -> tuple[int, str]:
    import base64
    b64 = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
    script = (
        f"CID=$(docker ps --format '{{{{.ID}}}}' | while read id; do "
        f"lbl=$(docker inspect -f '{{{{.Config.Hostname}}}}' $id 2>/dev/null); "
        f"if [ \"$lbl\" = \"{container_name}\" ]; then echo $id; break; fi; done); "
        f"if [ -z \"$CID\" ]; then echo 'CONTAINER_NOT_FOUND:{container_name}' >&2; exit 2; fi; "
        f"echo '{b64}' | base64 -d | docker exec -i $CID sh"
    )
    _, stdout, stderr = ssh.exec_command(script, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    rc = stdout.channel.recv_exit_status()
    return rc, (out + "\n" + err).strip()


def vyos_exec(host: str, port: int, cmd: str, timeout: int = 12) -> str:
    """Send an operational command over the VyOS telnet serial console with no pager."""
    s = socket.create_connection((host, port), timeout=10)
    s.settimeout(0.4)
    try:
        # Exit any stuck pager first, then ensure prompt
        s.sendall(b"q\n")
        time.sleep(0.4)
        buf = b""
        for _ in range(5):
            try:
                buf += s.recv(4096)
            except socket.timeout:
                break
        text = ANSI_RE.sub("", buf.decode("utf-8", errors="replace"))
        if "login:" in text.lower():
            s.sendall(b"vyos\n")
            time.sleep(0.5)
            s.sendall(b"vyos\n")
            time.sleep(1.0)
            try:
                s.recv(4096)
            except socket.timeout:
                pass
        full_cmd = cmd if "no-more" in cmd else f"{cmd} | no-more"
        s.sendall(f"{full_cmd}\n".encode("utf-8"))
        end = time.time() + timeout
        out = b""
        idle = 0
        while time.time() < end:
            try:
                chunk = s.recv(8192)
                if chunk:
                    out += chunk
                    idle = 0
                    cleaned = ANSI_RE.sub("", out.decode("utf-8", errors="replace"))
                    if re.search(r"vyos@[\w-]+:\S*\$ ?$", cleaned.strip()):
                        break
                else:
                    idle += 1
                    if idle > 3:
                        break
            except socket.timeout:
                idle += 1
                cleaned = ANSI_RE.sub("", out.decode("utf-8", errors="replace"))
                if idle >= 3 and re.search(r"[\$#] ?$", cleaned.strip()):
                    break
        cleaned = ANSI_RE.sub("", out.decode("utf-8", errors="replace"))
        lines = cleaned.splitlines()
        if lines and cmd[:15] in lines[0]:
            lines = lines[1:]
        if lines and re.search(r"vyos@[\w-]+:\S*\$ ?$", lines[-1].strip()):
            lines = lines[:-1]
        return "\n".join(lines).strip()
    finally:
        s.close()


def http_probe(ssh, src: str, url: str, expect_substring: str) -> tuple[bool, str]:
    cmd = f"wget -qO- -T 4 '{url}' 2>&1 || echo '__FAIL__'"
    rc, out = docker_exec(ssh, src, cmd)
    ok = ("__FAIL__" not in out) and (expect_substring in out)
    return ok, out.splitlines()[0][:120] if out else "(no output)"


def tcp_probe(ssh, src: str, dst: str, port: int, expect_banner: str = "") -> tuple[bool, str]:
    if expect_banner:
        cmd = f"printf '\\n' | nc -w 3 {dst} {port} 2>&1 | head -n 1 || echo '__FAIL__'"
    else:
        cmd = f"nc -zw 3 {dst} {port} 2>&1 && echo '__OPEN__' || echo '__CLOSED__'"
    rc, out = docker_exec(ssh, src, cmd)
    if expect_banner:
        ok = ("__FAIL__" not in out) and (expect_banner in out)
    else:
        ok = "__OPEN__" in out
    return ok, out.splitlines()[0][:120] if out else "(no output)"


def ping_probe(ssh, src: str, dst: str) -> tuple[bool, str]:
    cmd = f"ping -c 2 -W 2 {dst} 2>&1"
    rc, out = docker_exec(ssh, src, cmd)
    m = re.search(r"(\d+% packet loss.*)", out)
    summary = m.group(1) if m else (out.splitlines()[-1][:100] if out else "(no output)")
    return rc == 0 and "100% packet loss" not in out, summary


def main():
    meta = json.loads(META_PATH.read_text(encoding="utf-8"))
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(VM_HOST, username=VM_USER, password=VM_PASS, timeout=15)

    # Clear previous drop log marker
    docker_exec(ssh, "HQ-SRV", "mkdir -p /var/log && : > /var/log/fw-drops.log")
    time.sleep(0.5)

    tests = [
        # PERMIT cases (10)
        ("T01", "PERMIT", "HQ-USER", "HQ-SRV:8080", "HTTP App interno", lambda: http_probe(ssh, "HQ-USER", "http://10.10.20.10:8080/", "HQ-SRV App OK")),
        ("T02", "PERMIT", "HQ-USER", "HQ-DMZ:80", "Portal web DMZ", lambda: http_probe(ssh, "HQ-USER", "http://10.10.30.10/", "HQ-DMZ Public Web Portal OK")),
        ("T03", "PERMIT", "HQ-USER", "EXT-CLIENT:80", "Salida Internet SNAT HQ (203.0.113.2)", lambda: http_probe(ssh, "HQ-USER", "http://192.0.2.10/", "203.0.113.2")),
        ("T04", "PERMIT", "HQ-MGMT", "HQ-SRV:22", "SSH administrativo interno", lambda: tcp_probe(ssh, "HQ-MGMT", "10.10.20.10", 22, "SSH-2.0")),
        ("T05", "PERMIT", "HQ-MGMT", "FW-HQ:22", "SSH firewall HQ local", lambda: tcp_probe(ssh, "HQ-MGMT", "10.10.99.1", 22, "SSH-2.0")),
        ("T06", "PERMIT", "HQ-MGMT", "FW-BRANCH:22", "SSH firewall Branch por VPN", lambda: tcp_probe(ssh, "HQ-MGMT", "172.31.255.2", 22, "SSH-2.0")),
        ("T07", "PERMIT", "EXT-CLIENT", "203.0.113.2:80", "DNAT entrante hacia HQ-DMZ", lambda: http_probe(ssh, "EXT-CLIENT", "http://203.0.113.2/", "HQ-DMZ Public Web Portal OK")),
        ("T08", "PERMIT", "BR-USER", "HQ-SRV:8080/5432", "App y DB remota por IPsec VTI", lambda: (
            (lambda a, b: (a[0] and b[0], f"HTTP={a[0]} DB={b[0]} ({b[1]})"))(
                http_probe(ssh, "BR-USER", "http://10.10.20.10:8080/", "HQ-SRV App OK"),
                tcp_probe(ssh, "BR-USER", "10.10.20.10", 5432, "HQ-DB-READY"),
            )
        )),
        ("T09", "PERMIT", "BR-USER", "HQ-DMZ:80", "Portal DMZ remoto por IPsec", lambda: http_probe(ssh, "BR-USER", "http://10.10.30.10/", "HQ-DMZ Public Web Portal OK")),
        ("T10", "PERMIT", "BR-GUEST", "EXT-CLIENT:80", "Internet aislado Guest SNAT (198.51.100.2)", lambda: http_probe(ssh, "BR-GUEST", "http://192.0.2.10/", "198.51.100.2")),
        # DENY cases (10)
        ("T11", "DENY", "HQ-USER", "HQ-SRV:22", "SSH bloqueado desde VLAN Usuarios", lambda: tcp_probe(ssh, "HQ-USER", "10.10.20.10", 22)),
        ("T12", "DENY", "HQ-USER", "HQ-SRV:5432", "DB directa bloqueada desde HQ-USER", lambda: tcp_probe(ssh, "HQ-USER", "10.10.20.10", 5432)),
        ("T13", "DENY", "HQ-USER", "HQ-MGMT (ICMP)", "Aislamiento plano de gestion", lambda: ping_probe(ssh, "HQ-USER", "10.10.99.10")),
        ("T14", "DENY", "HQ-DMZ", "HQ-SRV:8080", "Bloqueo movimiento lateral DMZ->SRV", lambda: tcp_probe(ssh, "HQ-DMZ", "10.10.20.10", 8080)),
        ("T15", "DENY", "HQ-DMZ", "HQ-USER (ICMP)", "Bloqueo movimiento lateral DMZ->USER", lambda: ping_probe(ssh, "HQ-DMZ", "10.10.10.10")),
        ("T16", "DENY", "EXT-CLIENT", "203.0.113.2:22", "SSH externo bloqueado en WAN HQ", lambda: tcp_probe(ssh, "EXT-CLIENT", "203.0.113.2", 22)),
        ("T17", "DENY", "BR-USER", "HQ-USER (ICMP)", "Aislamiento estaciones entre sedes", lambda: ping_probe(ssh, "BR-USER", "10.10.10.10")),
        ("T18", "DENY", "BR-USER", "FW-BRANCH:22", "SSH local bloqueado desde BR-USER", lambda: tcp_probe(ssh, "BR-USER", "10.20.40.1", 22)),
        ("T19", "DENY", "BR-GUEST", "BR-USER (ICMP)", "Aislamiento Guest->Branch LAN", lambda: ping_probe(ssh, "BR-GUEST", "10.20.40.10")),
        ("T20", "DENY", "BR-GUEST", "HQ-SRV:8080", "Aislamiento Guest->VPN/HQ", lambda: tcp_probe(ssh, "BR-GUEST", "10.10.20.10", 8080)),
    ]

    results = []
    passed = 0
    print("=== Running 20-Case Security Matrix Verification ===")
    for tid, expected, src, dst, desc, fn in tests:
        reachable, detail = fn()
        actual = "PERMIT" if reachable else "DENY"
        ok = (actual == expected)
        if ok:
            passed += 1
        mark = "PASS" if ok else "FAIL"
        print(f"  [{mark}] {tid} {src} -> {dst} | expected={expected} actual={actual} | {detail}")
        results.append({
            "id": tid,
            "expected": expected,
            "actual": actual,
            "passed": ok,
            "source": src,
            "destination": dst,
            "description": desc,
            "detail": detail,
        })

    time.sleep(1.5)
    # Collect syslog drop logs from HQ-SRV and normalize one event per line
    _, drop_logs_raw = docker_exec(ssh, "HQ-SRV", "cat /var/log/fw-drops.log 2>/dev/null")
    # VyOS UDP syslog datagrams have no trailing newline; split on PRI prefix <N>
    events = [ev.strip() for ev in re.split(r"(?=<\d+>)", drop_logs_raw) if ev.strip()]
    drop_logs = "\n".join(events[-80:])
    (ROOT / "evidence" / "firewall-drop-logs.txt").write_text(drop_logs + "\n", encoding="utf-8")

    # Collect operational state from both VyOS firewalls
    op_sections = []
    for fw_name in ("FW-HQ", "FW-BRANCH"):
        n = meta["nodes"][fw_name]
        host = n["console_host"] or VM_HOST
        port = n["console"]
        op_sections.append(f"==================== {fw_name} ====================")
        for cmd in [
            "show vpn ike sa",
            "show vpn ipsec sa",
            "show ip ospf neighbor",
            "show bfd peers",
            "show ip route ospf",
            "show firewall summary",
        ]:
            out = vyos_exec(host, port, cmd)
            op_sections.append(f"\n--- {cmd} ---\n{out}")

    (ROOT / "evidence" / "vyos-operational-state.txt").write_text("\n".join(op_sections) + "\n", encoding="utf-8")

    # Check BR-GUEST route exclusion on FW-HQ
    hq_ospf = vyos_exec(meta["nodes"]["FW-HQ"]["console_host"] or VM_HOST, meta["nodes"]["FW-HQ"]["console"], "show ip route 10.20.50.0/24")
    guest_absent = ("Network not in table" in hq_ospf) or ("10.20.50.0/24" not in hq_ospf)

    report = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "project": meta["project_name"],
        "summary": {
            "total": len(results),
            "passed": passed,
            "failed": len(results) - passed,
            "guest_route_absent_on_hq": guest_absent,
            "syslog_lines_captured": len([ln for ln in drop_logs.splitlines() if ln.strip()]),
        },
        "results": results,
    }
    (ROOT / "evidence" / "security-matrix-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    md = [
        "# Reporte de matriz de seguridad en vivo",
        "",
        f"Fecha UTC: `{report['timestamp']}`  ",
        f"Resultado global: **{passed}/{len(results)}** pruebas conforme a la politica  ",
        f"Ruta `10.20.50.0/24` (`BR-GUEST`) ausente en `FW-HQ`: `{guest_absent}`  ",
        f"Lineas Syslog de eventos firewall recibidas en `HQ-SRV`: `{report['summary']['syslog_lines_captured']}`",
        "",
        "| ID | Origen | Destino | Esperado | Real | Estado | Evidencia |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        st = "PASS" if r["passed"] else "FAIL"
        det = r["detail"].replace("|", "/")
        md.append(f"| {r['id']} | `{r['source']}` | `{r['destination']}` | {r['expected']} | {r['actual']} | {st} | {det} |")
    (ROOT / "evidence" / "security-matrix-report.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    ssh.close()
    print(f"\n=== MATRIX COMPLETE: {passed}/{len(results)} PASSED | guest_absent={guest_absent} | syslog_lines={report['summary']['syslog_lines_captured']} ===")
    if passed != len(results) or not guest_absent:
        sys.exit(1)


if __name__ == "__main__":
    main()
