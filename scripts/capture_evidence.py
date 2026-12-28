"""Capture real .pcap files from GNS3 links and dissect them with Wireshark tshark.

Captures:
  1. evidence/pcap/wan-primary-ipsec-esp.pcap   (FW-HQ:eth0 <-> ISP-PRIMARY:eth0)
  2. evidence/pcap/wan-backup-failover-esp.pcap (FW-HQ:eth2 <-> ISP-BACKUP:eth0)
  3. evidence/pcap/hq-trunk-8021q.pcap          (FW-HQ:eth1 <-> SW-HQ:port0)
  4. evidence/pcap/wan-nat-dnat.pcap            (ISP-PRIMARY:eth2 <-> EXT-CLIENT:eth0)
"""
import json
import subprocess
import time
import urllib.request
from pathlib import Path
import paramiko

GNS3_API = "http://127.0.0.1:3081/v2"
VM_HOST = "192.168.88.128"
VM_USER = "gns3"
VM_PASS = "gns3"
TSHARK = r"C:\Program Files\Wireshark\tshark.exe"

ROOT = Path(__file__).resolve().parent.parent
META_PATH = ROOT / "evidence" / "topology-meta.json"
PCAP_DIR = ROOT / "evidence" / "pcap"
TSHARK_DIR = ROOT / "evidence" / "tshark"


def api(method: str, path: str, body=None, raw: bool = False):
    url = f"{GNS3_API}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=60) as resp:
        content = resp.read()
        if raw:
            return content
        return json.loads(content.decode("utf-8")) if content else None


def find_link_id(meta: dict, node_a: str, adapter_a: int, port_a: int, node_b: str) -> str:
    id_a = meta["nodes"][node_a]["node_id"]
    id_b = meta["nodes"][node_b]["node_id"]
    for lk in meta["links"]:
        eps = lk["nodes"]
        pair_ids = {eps[0]["node_id"], eps[1]["node_id"]}
        if pair_ids == {id_a, id_b}:
            for ep in eps:
                if ep["node_id"] == id_a and ep["adapter_number"] == adapter_a and ep["port_number"] == port_a:
                    return lk["link_id"]
    raise RuntimeError(f"Link not found: {node_a}[{adapter_a}:{port_a}] <-> {node_b}")


def docker_exec(ssh, container_name: str, cmd: str):
    import base64
    b64 = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
    script = (
        f"CID=$(docker ps --format '{{{{.ID}}}}' | while read id; do "
        f"lbl=$(docker inspect -f '{{{{.Config.Hostname}}}}' $id 2>/dev/null); "
        f"if [ \"$lbl\" = \"{container_name}\" ]; then echo $id; break; fi; done); "
        f"echo '{b64}' | base64 -d | docker exec -i $CID sh"
    )
    _, stdout, stderr = ssh.exec_command(script, timeout=30)
    stdout.read()
    stderr.read()


def capture_link(pid: str, link_id: str, out_file: Path, ssh, traffic_fn, wait_after: float = 2.0):
    fname = out_file.stem + ".pcap"
    print(f"  [CAPTURE] Starting {fname} on link {link_id[:8]}...", flush=True)
    # Remove any previous file with same name on VM
    vm_pcap = f"/opt/gns3/projects/{pid}/project-files/captures/{fname}"
    _, so, _ = ssh.exec_command(f"rm -f {vm_pcap}")
    so.read()
    api("POST", f"/projects/{pid}/links/{link_id}/start_capture", {"capture_file_name": fname, "data_link_type": "DLT_EN10MB"})
    time.sleep(1.5)
    try:
        traffic_fn()
        time.sleep(wait_after)
    finally:
        api("POST", f"/projects/{pid}/links/{link_id}/stop_capture")
    time.sleep(1.0)
    # Fetch complete pcap directly from GNS3 VM captures directory via SFTP
    sftp = ssh.open_sftp()
    try:
        sftp.get(vm_pcap, str(out_file))
    finally:
        sftp.close()
    print(f"  [OK] Saved {out_file.name} ({out_file.stat().st_size} bytes)", flush=True)


def run_tshark(pcap: Path, out_txt: Path, extra_args: list[str] = None):
    args = [TSHARK, "-r", str(pcap)]
    if extra_args:
        args += extra_args
    proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out_txt.write_text(proc.stdout + (f"\n[STDERR]\n{proc.stderr}" if proc.stderr.strip() else ""), encoding="utf-8")
    print(f"  [TSHARK] {out_txt.name}: {len(proc.stdout.splitlines())} lines", flush=True)


def main():
    meta = json.loads(META_PATH.read_text(encoding="utf-8"))
    pid = meta["project_id"]
    PCAP_DIR.mkdir(parents=True, exist_ok=True)
    TSHARK_DIR.mkdir(parents=True, exist_ok=True)

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(VM_HOST, username=VM_USER, password=VM_PASS, timeout=15)

    # 1. WAN Primary IPsec ESP
    lk_pri = find_link_id(meta, "FW-HQ", 0, 0, "ISP-PRIMARY")
    def gen_vpn():
        docker_exec(ssh, "BR-USER", "ping -c 6 10.10.20.10; wget -qO- http://10.10.20.10:8080/ >/dev/null 2>&1; wget -qO- http://10.10.30.10/ >/dev/null 2>&1")
    capture_link(pid, lk_pri, PCAP_DIR / "wan-primary-ipsec-esp.pcap", ssh, gen_vpn)

    # 2. HQ Trunk 802.1Q (all 4 VLANs!)
    lk_trunk = find_link_id(meta, "FW-HQ", 1, 0, "SW-HQ")
    def gen_vlans():
        docker_exec(ssh, "HQ-USER", "ping -c 2 10.10.20.10; wget -qO- http://10.10.20.10:8080/ >/dev/null 2>&1; wget -qO- http://10.10.30.10/ >/dev/null 2>&1")
        docker_exec(ssh, "HQ-MGMT", "ping -c 2 10.10.20.10; nc -zw 2 10.10.20.10 22")
        docker_exec(ssh, "BR-USER", "ping -c 2 10.10.20.10")
    capture_link(pid, lk_trunk, PCAP_DIR / "hq-trunk-8021q.pcap", ssh, gen_vlans)

    # 3. WAN NAT / DNAT
    lk_inet = find_link_id(meta, "ISP-PRIMARY", 2, 0, "EXT-CLIENT")
    def gen_nat():
        docker_exec(ssh, "HQ-USER", "wget -qO- http://192.0.2.10/ >/dev/null 2>&1")
        docker_exec(ssh, "BR-GUEST", "wget -qO- http://192.0.2.10/ >/dev/null 2>&1")
        docker_exec(ssh, "EXT-CLIENT", "wget -qO- http://203.0.113.2/ >/dev/null 2>&1")
    capture_link(pid, lk_inet, PCAP_DIR / "wan-nat-dnat.pcap", ssh, gen_nat)

    # 4. WAN Backup Failover ESP (cut primary briefly, send cross-site traffic over vti1, restore)
    lk_bkp = find_link_id(meta, "FW-HQ", 2, 0, "ISP-BACKUP")
    def gen_bkp():
        docker_exec(ssh, "ISP-PRIMARY", "ip link set eth0 down")
        time.sleep(3.5)
        docker_exec(ssh, "BR-USER", "ping -c 6 10.10.20.10; wget -qO- http://10.10.20.10:8080/ >/dev/null 2>&1")
        time.sleep(1.0)
        docker_exec(ssh, "ISP-PRIMARY", "ip link set eth0 up")
    capture_link(pid, lk_bkp, PCAP_DIR / "wan-backup-failover-esp.pcap", ssh, gen_bkp, wait_after=1.0)

    ssh.close()

    print("=== Dissecting Captures with tshark ===")
    run_tshark(PCAP_DIR / "wan-primary-ipsec-esp.pcap", TSHARK_DIR / "wan-primary-ipsec-esp.txt", ["-Y", "esp || isakmp"])
    run_tshark(PCAP_DIR / "wan-primary-ipsec-esp.pcap", TSHARK_DIR / "wan-primary-esp-verbose.txt", ["-Y", "esp", "-c", "2", "-V"])
    run_tshark(PCAP_DIR / "wan-primary-ipsec-esp.pcap", TSHARK_DIR / "wan-primary-plaintext-check.txt", ["-Y", "http || icmp || ip.addr == 10.10.20.10 || ip.addr == 10.20.40.10"])
    run_tshark(PCAP_DIR / "wan-backup-failover-esp.pcap", TSHARK_DIR / "wan-backup-failover-esp.txt", ["-Y", "esp || isakmp"])
    run_tshark(PCAP_DIR / "hq-trunk-8021q.pcap", TSHARK_DIR / "hq-trunk-8021q.txt", ["-Y", "vlan", "-T", "fields", "-e", "frame.number", "-e", "frame.time_relative", "-e", "vlan.id", "-e", "ip.src", "-e", "ip.dst", "-e", "_ws.col.Protocol", "-e", "_ws.col.Info"])
    run_tshark(PCAP_DIR / "hq-trunk-8021q.pcap", TSHARK_DIR / "hq-trunk-8021q-summary.txt", ["-Y", "vlan"])
    run_tshark(PCAP_DIR / "wan-nat-dnat.pcap", TSHARK_DIR / "wan-nat-dnat.txt", ["-Y", "http || tcp.port == 80"])

    print("=== ALL CAPTURES AND TSHARK ANALYSES COMPLETE ===")


if __name__ == "__main__":
    main()
