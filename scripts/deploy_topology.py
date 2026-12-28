"""Deploy the GNS3 topology for multisite-vyos-vpn via the local GNS3 REST API.

Creates 12 nodes:
  - FW-HQ, FW-BRANCH (VyOS-1.5 QEMU on vm)
  - ISP-PRIMARY, ISP-BACKUP (FRR-Lab Docker on vm)
  - SW-HQ, SW-BRANCH (ethernet_switch with dot1q trunk + access VLANs on vm)
  - HQ-USER, HQ-SRV, HQ-DMZ, HQ-MGMT, BR-USER, BR-GUEST, EXT-CLIENT (Alpine Linux on vm)

Also adds visual zone rectangles/labels in GNS3, starts all nodes, and configures
the two ISP routers + all 7 Alpine hosts (including lightweight TCP/HTTP/Syslog services).
"""
import json
import sys
import time
import urllib.request
import urllib.error
import paramiko

GNS3_API = "http://127.0.0.1:3081/v2"
PROJECT_NAME = "multisite-vyos-vpn"
VM_HOST = "192.168.88.128"
VM_USER = "gns3"
VM_PASS = "gns3"

FRR_TPL_ID = "9d74e110-3c94-47d9-b01c-69a17c0f6e01"
ALPINE_TPL_ID = "6fa71ec7-3b69-4049-a01d-3de18bb651e1"
SWITCH_TPL_ID = "1966b864-93e7-32d5-965f-001384eec461"


def api(method: str, path: str, body=None, timeout: int = 60):
    url = f"{GNS3_API}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"GNS3 API {method} {path} -> HTTP {e.code}: {detail}")


def find_vyos_template_id() -> str:
    tpls = api("GET", "/templates")
    for t in tpls:
        if t["name"] == "VyOS-1.5":
            return t["template_id"]
    raise RuntimeError("Template 'VyOS-1.5' not found in GNS3!")


def create_or_open_project() -> dict:
    projects = api("GET", "/projects")
    for p in projects:
        if p["name"] == PROJECT_NAME:
            if p["status"] != "opened":
                api("POST", f"/projects/{p['project_id']}/open")
            print(f"[OK] Opened existing project {PROJECT_NAME} ({p['project_id']})")
            return p
    p = api("POST", "/projects", {"name": PROJECT_NAME})
    print(f"[OK] Created project {PROJECT_NAME} ({p['project_id']})")
    return p


def create_node_from_tpl(pid: str, tpl_id: str, name: str, x: int, y: int) -> dict:
    node = api(
        "POST",
        f"/projects/{pid}/templates/{tpl_id}",
        {"x": x, "y": y, "compute_id": "vm"},
    )
    node = api("PUT", f"/projects/{pid}/nodes/{node['node_id']}", {"name": name})
    print(f"  + {name} ({node['node_type']}) console={node.get('console')}")
    return node


def add_rect(pid: str, x: int, y: int, w: int, h: int, stroke: str, fill: str):
    svg = (
        f'<svg width="{w}" height="{h}">'
        f'<rect width="{w}" height="{h}" rx="12" ry="12" '
        f'fill="{fill}" fill-opacity="0.18" stroke="{stroke}" stroke-width="2" stroke-dasharray="6,4"/>'
        f"</svg>"
    )
    api("POST", f"/projects/{pid}/drawings", {"x": x, "y": y, "z": -1, "svg": svg})


def add_label(pid: str, x: int, y: int, text: str, color: str = "#e2e8f0", size: int = 12):
    svg = (
        f'<svg width="420" height="30">'
        f'<text fill="{color}" font-family="monospace" font-size="{size}" font-weight="bold" x="4" y="18">'
        f"{text}</text></svg>"
    )
    api("POST", f"/projects/{pid}/drawings", {"x": x, "y": y, "z": 1, "svg": svg})


def link_nodes(pid: str, n1: dict, a1: int, p1: int, n2: dict, a2: int, p2: int):
    api(
        "POST",
        f"/projects/{pid}/links",
        {
            "nodes": [
                {"node_id": n1["node_id"], "adapter_number": a1, "port_number": p1},
                {"node_id": n2["node_id"], "adapter_number": a2, "port_number": p2},
            ]
        },
    )
    print(f"  ~ {n1['name']}[{a1}:{p1}] <-> {n2['name']}[{a2}:{p2}]")


def docker_exec(ssh: paramiko.SSHClient, container_name: str, cmd: str, check: bool = True):
    import base64
    b64 = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
    script = (
        f"CID=$(docker ps --format '{{{{.ID}}}}' | while read id; do "
        f"lbl=$(docker inspect -f '{{{{.Config.Hostname}}}}' $id 2>/dev/null); "
        f"if [ \"$lbl\" = \"{container_name}\" ]; then echo $id; break; fi; done); "
        f"if [ -z \"$CID\" ]; then echo 'CONTAINER_NOT_FOUND:{container_name}' >&2; exit 2; fi; "
        f"echo '{b64}' | base64 -d | docker exec -i $CID sh"
    )
    stdin, stdout, stderr = ssh.exec_command(script, timeout=60)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    rc = stdout.channel.recv_exit_status()
    if rc != 0 and check:
        raise RuntimeError(f"docker_exec failed on {container_name} rc={rc}: {err.strip()} {out.strip()}")
    return out


def docker_put(ssh: paramiko.SSHClient, container_name: str, remote_path: str, content: str):
    b64 = __import__("base64").b64encode(content.encode("utf-8")).decode("ascii")
    docker_exec(ssh, container_name, f"echo '{b64}' | base64 -d > {remote_path}")


def main():
    vyos_tpl_id = find_vyos_template_id()
    proj = create_or_open_project()
    pid = proj["project_id"]

    existing = api("GET", f"/projects/{pid}/nodes")
    if existing:
        print(f"[INFO] Project already has {len(existing)} nodes; reusing topology.")
        nodes = {n["name"]: n for n in existing}
    else:
        print("=== Creating Nodes ===")
        # Zone drawings
        add_rect(pid, -220, -340, 440, 220, "#64748b", "#1e293b")
        add_label(pid, -205, -335, "WAN / DUAL-ISP (RFC 5737)", "#cbd5e1", 11)
        add_rect(pid, -520, -60, 470, 360, "#38bdf8", "#0c4a6e")
        add_label(pid, -505, -55, "SEDE CENTRAL (HQ) - 10.10.0.0/16", "#7dd3fc", 11)
        add_rect(pid, 50, -60, 470, 360, "#34d399", "#064e3b")
        add_label(pid, 65, -55, "SUCURSAL (BRANCH) - 10.20.0.0/16", "#6ee7b7", 11)

        nodes = {}
        nodes["EXT-CLIENT"] = create_node_from_tpl(pid, ALPINE_TPL_ID, "EXT-CLIENT", -30, -310)
        nodes["ISP-PRIMARY"] = create_node_from_tpl(pid, FRR_TPL_ID, "ISP-PRIMARY", -150, -210)
        nodes["ISP-BACKUP"] = create_node_from_tpl(pid, FRR_TPL_ID, "ISP-BACKUP", 90, -210)

        nodes["FW-HQ"] = create_node_from_tpl(pid, vyos_tpl_id, "FW-HQ", -310, 0)
        nodes["SW-HQ"] = create_node_from_tpl(pid, SWITCH_TPL_ID, "SW-HQ", -310, 115)
        nodes["HQ-USER"] = create_node_from_tpl(pid, ALPINE_TPL_ID, "HQ-USER", -475, 220)
        nodes["HQ-SRV"] = create_node_from_tpl(pid, ALPINE_TPL_ID, "HQ-SRV", -365, 220)
        nodes["HQ-DMZ"] = create_node_from_tpl(pid, ALPINE_TPL_ID, "HQ-DMZ", -255, 220)
        nodes["HQ-MGMT"] = create_node_from_tpl(pid, ALPINE_TPL_ID, "HQ-MGMT", -145, 220)

        nodes["FW-BRANCH"] = create_node_from_tpl(pid, vyos_tpl_id, "FW-BRANCH", 250, 0)
        nodes["SW-BRANCH"] = create_node_from_tpl(pid, SWITCH_TPL_ID, "SW-BRANCH", 250, 115)
        nodes["BR-USER"] = create_node_from_tpl(pid, ALPINE_TPL_ID, "BR-USER", 180, 220)
        nodes["BR-GUEST"] = create_node_from_tpl(pid, ALPINE_TPL_ID, "BR-GUEST", 320, 220)

        # Configure FRR routers with 4 adapters so eth0..eth3 exist
        for isp in ("ISP-PRIMARY", "ISP-BACKUP"):
            api("PUT", f"/projects/{pid}/nodes/{nodes[isp]['node_id']}", {"properties": {"adapters": 4}})
            nodes[isp] = api("GET", f"/projects/{pid}/nodes/{nodes[isp]['node_id']}")

        # Configure 802.1Q VLAN mappings on SW-HQ and SW-BRANCH
        print("=== Configuring 802.1Q Switch Ports ===")
        sw_hq_ports = [
            {"name": "Ethernet0", "port_number": 0, "type": "dot1q", "vlan": 1, "ethertype": ""},
            {"name": "Ethernet1", "port_number": 1, "type": "access", "vlan": 10, "ethertype": ""},
            {"name": "Ethernet2", "port_number": 2, "type": "access", "vlan": 20, "ethertype": ""},
            {"name": "Ethernet3", "port_number": 3, "type": "access", "vlan": 30, "ethertype": ""},
            {"name": "Ethernet4", "port_number": 4, "type": "access", "vlan": 99, "ethertype": ""},
            {"name": "Ethernet5", "port_number": 5, "type": "access", "vlan": 1, "ethertype": ""},
            {"name": "Ethernet6", "port_number": 6, "type": "access", "vlan": 1, "ethertype": ""},
            {"name": "Ethernet7", "port_number": 7, "type": "access", "vlan": 1, "ethertype": ""},
        ]
        api(
            "PUT",
            f"/projects/{pid}/nodes/{nodes['SW-HQ']['node_id']}",
            {"properties": {"ports_mapping": sw_hq_ports}},
        )
        sw_br_ports = [
            {"name": "Ethernet0", "port_number": 0, "type": "dot1q", "vlan": 1, "ethertype": ""},
            {"name": "Ethernet1", "port_number": 1, "type": "access", "vlan": 40, "ethertype": ""},
            {"name": "Ethernet2", "port_number": 2, "type": "access", "vlan": 50, "ethertype": ""},
            {"name": "Ethernet3", "port_number": 3, "type": "access", "vlan": 1, "ethertype": ""},
            {"name": "Ethernet4", "port_number": 4, "type": "access", "vlan": 1, "ethertype": ""},
            {"name": "Ethernet5", "port_number": 5, "type": "access", "vlan": 1, "ethertype": ""},
            {"name": "Ethernet6", "port_number": 6, "type": "access", "vlan": 1, "ethertype": ""},
            {"name": "Ethernet7", "port_number": 7, "type": "access", "vlan": 1, "ethertype": ""},
        ]
        api(
            "PUT",
            f"/projects/{pid}/nodes/{nodes['SW-BRANCH']['node_id']}",
            {"properties": {"ports_mapping": sw_br_ports}},
        )

        # Wait a moment for adapter update
        print("=== Wiring Links ===")
        # Note: QEMU adapters use (adapter_number=i, port_number=0)
        # Docker adapters use (adapter_number=i, port_number=0)
        # Ethernet switch uses (adapter_number=0, port_number=i)
        link_nodes(pid, nodes["FW-HQ"], 0, 0, nodes["ISP-PRIMARY"], 0, 0)      # FW-HQ eth0 <-> ISP-PRIMARY eth0
        link_nodes(pid, nodes["FW-BRANCH"], 0, 0, nodes["ISP-PRIMARY"], 1, 0)  # FW-BR eth0 <-> ISP-PRIMARY eth1
        link_nodes(pid, nodes["EXT-CLIENT"], 0, 0, nodes["ISP-PRIMARY"], 2, 0) # EXT-CLIENT eth0 <-> ISP-PRIMARY eth2
        link_nodes(pid, nodes["ISP-PRIMARY"], 3, 0, nodes["ISP-BACKUP"], 2, 0) # ISP transit 100.64.0.0/30

        link_nodes(pid, nodes["FW-HQ"], 2, 0, nodes["ISP-BACKUP"], 0, 0)       # FW-HQ eth2 <-> ISP-BACKUP eth0
        link_nodes(pid, nodes["FW-BRANCH"], 2, 0, nodes["ISP-BACKUP"], 1, 0)   # FW-BR eth2 <-> ISP-BACKUP eth1

        link_nodes(pid, nodes["FW-HQ"], 1, 0, nodes["SW-HQ"], 0, 0)            # 802.1Q trunk
        link_nodes(pid, nodes["HQ-USER"], 0, 0, nodes["SW-HQ"], 0, 1)          # VLAN 10
        link_nodes(pid, nodes["HQ-SRV"], 0, 0, nodes["SW-HQ"], 0, 2)           # VLAN 20
        link_nodes(pid, nodes["HQ-DMZ"], 0, 0, nodes["SW-HQ"], 0, 3)           # VLAN 30
        link_nodes(pid, nodes["HQ-MGMT"], 0, 0, nodes["SW-HQ"], 0, 4)          # VLAN 99

        link_nodes(pid, nodes["FW-BRANCH"], 1, 0, nodes["SW-BRANCH"], 0, 0)    # 802.1Q trunk
        link_nodes(pid, nodes["BR-USER"], 0, 0, nodes["SW-BRANCH"], 0, 1)      # VLAN 40
        link_nodes(pid, nodes["BR-GUEST"], 0, 0, nodes["SW-BRANCH"], 0, 2)     # VLAN 50

    print("=== Starting All Nodes ===")
    api("POST", f"/projects/{pid}/nodes/start", timeout=120)
    time.sleep(8)

    # Save node metadata for other scripts
    refreshed = api("GET", f"/projects/{pid}/nodes")
    links = api("GET", f"/projects/{pid}/links")
    meta = {
        "project_id": pid,
        "project_name": PROJECT_NAME,
        "nodes": {
            n["name"]: {
                "node_id": n["node_id"],
                "node_type": n["node_type"],
                "console": n.get("console"),
                "console_host": n.get("console_host"),
                "status": n.get("status"),
            }
            for n in refreshed
        },
        "links": [
            {
                "link_id": lk["link_id"],
                "nodes": [
                    {
                        "node_id": ep["node_id"],
                        "adapter_number": ep["adapter_number"],
                        "port_number": ep["port_number"],
                    }
                    for ep in lk["nodes"]
                ],
            }
            for lk in links
        ],
    }
    import pathlib
    out_meta = pathlib.Path(__file__).resolve().parent.parent / "evidence" / "topology-meta.json"
    out_meta.parent.mkdir(parents=True, exist_ok=True)
    out_meta.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[OK] Saved topology metadata to {out_meta}")

    # Configure ISP routers & Alpine hosts via SSH to GNS3 VM + docker exec
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(VM_HOST, username=VM_USER, password=VM_PASS, timeout=15)

    print("=== Configuring ISP-PRIMARY and ISP-BACKUP ===")
    isp_pri_cmds = """
set -e
sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip link set eth0 up; ip addr flush dev eth0; ip addr add 203.0.113.1/30 dev eth0
ip link set eth1 up; ip addr flush dev eth1; ip addr add 198.51.100.1/30 dev eth1
ip link set eth2 up; ip addr flush dev eth2; ip addr add 192.0.2.1/24 dev eth2
ip link set eth3 up; ip addr flush dev eth3; ip addr add 100.64.0.1/30 dev eth3
ip route replace 203.0.113.4/30 via 100.64.0.2
ip route replace 198.51.100.4/30 via 100.64.0.2
ip addr show | grep 'inet '
ip route
"""
    print(docker_exec(ssh, "ISP-PRIMARY", isp_pri_cmds))

    isp_bkp_cmds = """
set -e
sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip link set eth0 up; ip addr flush dev eth0; ip addr add 203.0.113.5/30 dev eth0
ip link set eth1 up; ip addr flush dev eth1; ip addr add 198.51.100.5/30 dev eth1
ip link set eth2 up; ip addr flush dev eth2; ip addr add 100.64.0.2/30 dev eth2
ip route replace 192.0.2.0/24 via 100.64.0.1
ip addr show | grep 'inet '
ip route
"""
    print(docker_exec(ssh, "ISP-BACKUP", isp_bkp_cmds))

    # Persist ISP config text locally for GitHub repo
    root = pathlib.Path(__file__).resolve().parent.parent
    (root / "configs" / "isp-primary" / "config.txt").write_text(
        "# ISP-PRIMARY (FRR-Lab)\n"
        "hostname ISP-PRIMARY\n"
        "interface eth0\n ip address 203.0.113.1/30\n description Link-to-FW-HQ-WAN-PRI\n"
        "interface eth1\n ip address 198.51.100.1/30\n description Link-to-FW-BRANCH-WAN-PRI\n"
        "interface eth2\n ip address 192.0.2.1/24\n description Link-to-EXT-CLIENT-Internet\n"
        "interface eth3\n ip address 100.64.0.1/30\n description Transit-to-ISP-BACKUP\n"
        "ip route 203.0.113.4/30 100.64.0.2\n"
        "ip route 198.51.100.4/30 100.64.0.2\n"
        "# Note: 203.0.113.0/30 and 198.51.100.0/30 are isolated on ISP-PRIMARY so vti0 never leaks over ISP-BACKUP.\n",
        encoding="utf-8",
    )
    (root / "configs" / "isp-backup" / "config.txt").write_text(
        "# ISP-BACKUP (FRR-Lab)\n"
        "hostname ISP-BACKUP\n"
        "interface eth0\n ip address 203.0.113.5/30\n description Link-to-FW-HQ-WAN-BKP\n"
        "interface eth1\n ip address 198.51.100.5/30\n description Link-to-FW-BRANCH-WAN-BKP\n"
        "interface eth2\n ip address 100.64.0.2/30\n description Transit-to-ISP-PRIMARY\n"
        "ip route 192.0.2.0/24 100.64.0.1\n",
        encoding="utf-8",
    )

    print("=== Configuring 7 Alpine Hosts & Services ===")
    host_ips = {
        "HQ-USER": ("10.10.10.10/24", "10.10.10.1"),
        "HQ-SRV": ("10.10.20.10/24", "10.10.20.1"),
        "HQ-DMZ": ("10.10.30.10/24", "10.10.30.1"),
        "HQ-MGMT": ("10.10.99.10/24", "10.10.99.1"),
        "BR-USER": ("10.20.40.10/24", "10.20.40.1"),
        "BR-GUEST": ("10.20.50.10/24", "10.20.50.1"),
        "EXT-CLIENT": ("192.0.2.10/24", "192.0.2.1"),
    }
    for name, (cidr, gw) in host_ips.items():
        cmd = (
            f"ip link set eth0 up; ip addr flush dev eth0; ip addr add {cidr} dev eth0; "
            f"ip route replace default via {gw}"
        )
        docker_exec(ssh, name, cmd)
        print(f"  [OK] {name}: {cidr} gw {gw}")

    # Install lightweight servers using Python3 if present, otherwise busybox/nc/sh
    # Check python3 availability on HQ-SRV, HQ-DMZ, EXT-CLIENT
    for srv in ("HQ-SRV", "HQ-DMZ", "EXT-CLIENT"):
        has_py = docker_exec(ssh, srv, "command -v python3 || echo NONE", check=False).strip()
        print(f"  [INFO] {srv} python3={has_py}")

    # Lightweight pure-busybox services fallback + python3 if installed
    # Use small Python server if available; otherwise install via nothing (no internet inside isolated hosts)
    # Wait: check what tools alpine:latest has! (nc, httpd, telnetd, awk, socat, etc.)
    tools = docker_exec(ssh, "HQ-SRV", "for t in nc httpd python3 busybox socat awk; do command -v $t || true; done", check=False)
    print(f"  [INFO] Alpine tools:\n{tools.strip()}")

    # Start services on HQ-SRV (ports 8080 HTTP, 5432 DB mock, 22 SSH banner mock, 514 UDP syslog)
    srv_script = r"""#!/bin/sh
pkill -f "nc -lk" 2>/dev/null || true
pkill -f "syslog_collector.py" 2>/dev/null || true
pkill -f "srv_daemons.py" 2>/dev/null || true
mkdir -p /var/log /www
echo "HQ-SRV App OK (10.10.20.10:8080)" > /www/index.html
if command -v python3 >/dev/null 2>&1; then
  nohup python3 /root/srv_daemons.py >/tmp/srv.log 2>&1 &
else
  # Busybox nc fallback (HTTP + TCP mock banners + UDP 514 syslog)
  nohup sh -c 'while true; do printf "HTTP/1.1 200 OK\r\nContent-Length: 33\r\nConnection: close\r\n\r\nHQ-SRV App OK (10.10.20.10:8080)\n" | nc -l -p 8080 >/dev/null 2>&1; done' >/dev/null 2>&1 &
  nohup sh -c 'while true; do printf "HQ-DB-READY (PostgreSQL mock 10.10.20.10:5432)\n" | nc -l -p 5432 >/dev/null 2>&1; done' >/dev/null 2>&1 &
  nohup sh -c 'while true; do printf "SSH-2.0-OpenSSH_9.6 HQ-SRV-ADMIN\r\n" | nc -l -p 22 >/dev/null 2>&1; done' >/dev/null 2>&1 &
  nohup nc -u -l -p 514 >> /var/log/fw-drops.log 2>&1 &
fi
sleep 1
ps aux | grep -E 'nc|python|httpd' | grep -v grep || true
"""
    srv_py = r"""import socket, threading, datetime

def tcp_service(port, payload_fn):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(32)
    while True:
        conn, addr = s.accept()
        try:
            conn.settimeout(2.0)
            try:
                conn.recv(1024)
            except Exception:
                pass
            conn.sendall(payload_fn(addr[0]).encode("utf-8"))
        finally:
            conn.close()

def udp_syslog():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 514))
    with open("/var/log/fw-drops.log", "a", buffering=1) as fh:
        while True:
            data, addr = s.recvfrom(4096)
            ts = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
            msg = data.decode("utf-8", errors="replace").strip()
            fh.write(f"{ts} src={addr[0]} {msg}\n")

threading.Thread(target=tcp_service, args=(8080, lambda ip: (
    f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
    f"HQ-SRV App OK (10.10.20.10:8080) | client={ip}\n"
)), daemon=True).start()
threading.Thread(target=tcp_service, args=(5432, lambda ip: f"HQ-DB-READY (10.10.20.10:5432) client={ip}\n"), daemon=True).start()
threading.Thread(target=tcp_service, args=(22, lambda ip: f"SSH-2.0-OpenSSH_9.6 HQ-SRV client={ip}\r\n"), daemon=True).start()
udp_syslog()
"""
    docker_put(ssh, "HQ-SRV", "/root/srv_daemons.py", srv_py)
    docker_put(ssh, "HQ-SRV", "/root/start_services.sh", srv_script)
    print(docker_exec(ssh, "HQ-SRV", "chmod +x /root/start_services.sh && /root/start_services.sh"))

    dmz_script = r"""#!/bin/sh
pkill -f "dmz_http.py" 2>/dev/null || true
pkill -f "nc -l -p 80" 2>/dev/null || true
if command -v python3 >/dev/null 2>&1; then
  nohup python3 /root/dmz_http.py >/tmp/dmz.log 2>&1 &
else
  nohup sh -c 'while true; do printf "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nHQ-DMZ Public Web Portal OK (10.10.30.10:80)\n" | nc -l -p 80 >/dev/null 2>&1; done' >/dev/null 2>&1 &
fi
sleep 1
"""
    dmz_py = r"""import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 80))
s.listen(32)
while True:
    conn, addr = s.accept()
    try:
        conn.settimeout(2.0)
        try: conn.recv(1024)
        except Exception: pass
        body = f"HQ-DMZ Public Web Portal OK (10.10.30.10:80) | observed_src={addr[0]}\n"
        conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode())
    finally:
        conn.close()
"""
    docker_put(ssh, "HQ-DMZ", "/root/dmz_http.py", dmz_py)
    docker_put(ssh, "HQ-DMZ", "/root/start_services.sh", dmz_script)
    docker_exec(ssh, "HQ-DMZ", "chmod +x /root/start_services.sh && /root/start_services.sh")

    ext_script = r"""#!/bin/sh
pkill -f "ext_http.py" 2>/dev/null || true
pkill -f "nc -l -p 80" 2>/dev/null || true
if command -v python3 >/dev/null 2>&1; then
  nohup python3 /root/ext_http.py >/tmp/ext.log 2>&1 &
else
  nohup sh -c 'while true; do printf "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nEXT-WEB OK (192.0.2.10:80)\n" | nc -l -p 80 >/dev/null 2>&1; done' >/dev/null 2>&1 &
fi
sleep 1
"""
    ext_py = r"""import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 80))
s.listen(32)
while True:
    conn, addr = s.accept()
    try:
        conn.settimeout(2.0)
        try: conn.recv(1024)
        except Exception: pass
        body = f"EXT-WEB OK (192.0.2.10:80) | observed_client_ip={addr[0]}\n"
        conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode())
    finally:
        conn.close()
"""
    docker_put(ssh, "EXT-CLIENT", "/root/ext_http.py", ext_py)
    docker_put(ssh, "EXT-CLIENT", "/root/start_services.sh", ext_script)
    docker_exec(ssh, "EXT-CLIENT", "chmod +x /root/start_services.sh && /root/start_services.sh")

    ssh.close()
    print("\n=== TOPOLOGY & BASE HOSTS DEPLOYED SUCCESSFULLY ===")


if __name__ == "__main__":
    main()
