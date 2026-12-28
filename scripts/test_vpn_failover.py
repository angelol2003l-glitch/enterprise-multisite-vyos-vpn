"""Test Dual-WAN IPsec IKEv2 failover (vti0 -> vti1 -> failback to vti0).

Runs rapid ICMP probes from BR-USER -> HQ-SRV (10.10.20.10) while cutting the ISP-PRIMARY
interface facing FW-HQ, verifies traffic shifts from vti0 (172.31.255.1) to vti1 (172.31.255.5),
and restores ISP-PRIMARY to verify automatic OSPF/BFD failback to vti0.

Saves evidence/vpn-failover-report.json.
"""
import datetime
import json
import re
import socket
import time
from pathlib import Path
import paramiko

VM_HOST = "192.168.88.128"
VM_USER = "gns3"
VM_PASS = "gns3"
ROOT = Path(__file__).resolve().parent.parent
META_PATH = ROOT / "evidence" / "topology-meta.json"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\r")


def docker_exec(ssh, container_name: str, cmd: str, timeout: int = 60) -> tuple[int, str]:
    import base64
    b64 = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
    script = (
        f"CID=$(docker ps --format '{{{{.ID}}}}' | while read id; do "
        f"lbl=$(docker inspect -f '{{{{.Config.Hostname}}}}' $id 2>/dev/null); "
        f"if [ \"$lbl\" = \"{container_name}\" ]; then echo $id; break; fi; done); "
        f"echo '{b64}' | base64 -d | docker exec -i $CID sh"
    )
    _, stdout, stderr = ssh.exec_command(script, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    return stdout.channel.recv_exit_status(), (out + "\n" + err).strip()


def vyos_route(host: str, port: int, prefix: str = "10.10.20.0/24") -> str:
    s = socket.create_connection((host, port), timeout=10)
    s.settimeout(0.5)
    try:
        s.sendall(b"\n")
        time.sleep(0.4)
        try:
            b = s.recv(4096)
            if b"login:" in b.lower():
                s.sendall(b"vyos\n")
                time.sleep(0.5)
                s.sendall(b"vyos\n")
                time.sleep(1.0)
        except socket.timeout:
            pass
        s.sendall(f"show ip route {prefix}\n".encode("utf-8"))
        time.sleep(1.5)
        out = b""
        while True:
            try:
                c = s.recv(4096)
                if not c:
                    break
                out += c
            except socket.timeout:
                break
        return ANSI_RE.sub("", out.decode("utf-8", errors="replace")).strip()
    finally:
        s.close()


def run_probe_series(ssh, count: int = 80, interval: float = 0.25, cut_at: int = 16, restore_at: int = 50):
    samples = []
    t0 = time.time()
    for i in range(count):
        if i == cut_at:
            print(f"  [FAULT] seq={i} cutting ISP-PRIMARY eth0 (FW-HQ WAN Primary)...", flush=True)
            docker_exec(ssh, "ISP-PRIMARY", "ip link set eth0 down")
        elif i == restore_at:
            print(f"  [RECOVER] seq={i} restoring ISP-PRIMARY eth0...", flush=True)
            docker_exec(ssh, "ISP-PRIMARY", "ip link set eth0 up")

        ts = round(time.time() - t0, 2)
        rc, out = docker_exec(ssh, "BR-USER", "ping -c 1 -W 1 10.10.20.10 2>&1")
        m = re.search(r"time=([0-9.]+)\s*ms", out)
        ok = rc == 0 and m is not None
        rtt = float(m.group(1)) if ok else None
        samples.append({"seq": i, "t_sec": ts, "ok": ok, "rtt_ms": rtt})
        time.sleep(interval)
    return samples


def main():
    meta = json.loads(META_PATH.read_text(encoding="utf-8"))
    br_host = meta["nodes"]["FW-BRANCH"]["console_host"] or VM_HOST
    br_port = meta["nodes"]["FW-BRANCH"]["console"]

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(VM_HOST, username=VM_USER, password=VM_PASS, timeout=15)

    print("=== Dual-WAN IPsec Failover Test (vti0 -> vti1 -> vti0) ===")
    route_before = vyos_route(br_host, br_port)
    print(f"Route before cut:\n{route_before[:400]}\n")

    # Separate probe threads so route check happens mid-outage
    samples = []
    t0 = time.time()
    cut_at = 12
    restore_at = 42
    route_during = ""
    total_probes = 68

    for i in range(total_probes):
        if i == cut_at:
            print(f"  [FAULT] t={round(time.time()-t0,2)}s cutting ISP-PRIMARY eth0...", flush=True)
            docker_exec(ssh, "ISP-PRIMARY", "ip link set eth0 down")
        elif i == cut_at + 18:
            route_during = vyos_route(br_host, br_port)
        elif i == restore_at:
            print(f"  [RECOVER] t={round(time.time()-t0,2)}s restoring ISP-PRIMARY eth0...", flush=True)
            docker_exec(ssh, "ISP-PRIMARY", "ip link set eth0 up")

        ts = round(time.time() - t0, 2)
        rc, out = docker_exec(ssh, "BR-USER", "ping -c 1 -W 1 10.10.20.10 2>&1")
        m = re.search(r"time=([0-9.]+)\s*ms", out)
        ok = rc == 0 and m is not None
        rtt = float(m.group(1)) if ok else None
        samples.append({"seq": i, "t_sec": ts, "ok": ok, "rtt_ms": rtt})
        time.sleep(0.15)

    # Give OSPF/BFD a few seconds to fail back cleanly
    time.sleep(6)
    route_after = vyos_route(br_host, br_port)

    # Compute failover metrics
    lost_during_cut = sum(1 for s in samples if cut_at <= s["seq"] < restore_at and not s["ok"])
    cut_t = samples[cut_at]["t_sec"]
    lost_ts = [s["t_sec"] for s in samples if cut_at <= s["seq"] < restore_at and not s["ok"]]
    recovered_after_cut = [s["t_sec"] for s in samples if s["seq"] > cut_at and s["ok"] and lost_ts and s["t_sec"] > max(lost_ts)]
    if lost_ts and recovered_after_cut:
        failover_sec = round(recovered_after_cut[0] - lost_ts[0], 2)
    else:
        failover_sec = 0.0

    switched_to_vti1 = ("vti1" in route_during) or ("172.31.255.5" in route_during)
    returned_to_vti0 = ("vti0" in route_after) or ("172.31.255.1" in route_after)

    report = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "cut_seq": cut_at,
        "restore_seq": restore_at,
        "cut_time_sec": cut_t,
        "restore_time_sec": samples[restore_at]["t_sec"],
        "packets_lost_during_failover": lost_during_cut,
        "estimated_convergence_sec": failover_sec,
        "switched_to_vti1": switched_to_vti1,
        "returned_to_vti0": returned_to_vti0,
        "route_before": route_before,
        "route_during_failover": route_during,
        "route_after_failback": route_after,
        "samples": samples,
    }
    (ROOT / "evidence" / "vpn-failover-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    ssh.close()
    print(f"\n=== FAILOVER REPORT: lost={lost_during_cut}, conv={failover_sec}s, vti1={switched_to_vti1}, failback_vti0={returned_to_vti0} ===")


if __name__ == "__main__":
    main()
