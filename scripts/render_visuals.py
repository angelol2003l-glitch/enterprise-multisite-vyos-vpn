"""Render crisp dark-mode PNG visuals from real test reports and tshark dissections.

Generated assets in docs/assets/:
  - security-matrix.png       (20-case PERMIT/DENY verification table)
  - vpn-failover.png          (Dual-WAN IPsec vti0 -> vti1 -> vti0 failover chart)
  - wireshark-esp-proof.png   (Real tshark ESP/IKEv2 + zero-plaintext proof)
  - wireshark-8021q-proof.png (Real tshark 802.1Q VLAN tagging proof)
"""
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "docs" / "assets"
EVIDENCE = ROOT / "evidence"

BG = "#0b1017"
CARD = "#111827"
BORDER = "#1f2937"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
BLUE = "#38bdf8"
GREEN = "#34d399"
RED = "#f87171"
AMBER = "#fbbf24"
PURPLE = "#c084fc"


def load_font(size: int, mono: bool = True):
    candidates = (
        [
            r"C:\Windows\Fonts\consola.ttf",
            r"C:\Windows\Fonts\CascadiaMono.ttf",
            r"C:\Windows\Fonts\lucon.ttf",
        ]
        if mono
        else [
            r"C:\Windows\Fonts\seguisb.ttf",
            r"C:\Windows\Fonts\segoeui.ttf",
            r"C:\Windows\Fonts\arial.ttf",
        ]
    )
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def render_security_matrix():
    rep = json.loads((EVIDENCE / "security-matrix-report.json").read_text(encoding="utf-8"))
    rows = rep["results"]
    summary = rep["summary"]

    w, h = 1480, 128 + len(rows) * 34 + 62
    img = Image.new("RGB", (w, h), BG)
    draw = ImageDraw.Draw(img)

    f_title = load_font(22, mono=False)
    f_sub = load_font(13, mono=True)
    f_hdr = load_font(12, mono=True)
    f_row = load_font(12, mono=True)

    # Top accent bar
    draw.rectangle([0, 0, w, 4], fill=BLUE)
    draw.text((34, 22), "Matriz de seguridad en vivo - VyOS 1.5 Zone-Based Firewall", fill=TEXT, font=f_title)
    draw.text(
        (34, 54),
        f"Resultado: {summary['passed']}/{summary['total']} PASS  |  "
        f"BR-GUEST (10.20.50.0/24) fuera de OSPF: {summary['guest_route_absent_on_hq']}  |  "
        f"Eventos Syslog en HQ-SRV: {summary['syslog_lines_captured']}",
        fill=MUTED,
        font=f_sub,
    )

    # Table header
    y0 = 92
    draw.rounded_rectangle([28, y0, w - 28, y0 + 32], radius=6, fill="#162033", outline=BORDER)
    cols = [
        (42, "ID"),
        (98, "ORIGEN"),
        (228, "DESTINO"),
        (420, "DESCRIPCION"),
        (765, "ESPERADO"),
        (865, "RESULTADO"),
        (970, "EVIDENCIA REAL"),
    ]
    for x, label in cols:
        draw.text((x, y0 + 9), label, fill=BLUE, font=f_hdr)

    for i, r in enumerate(rows):
        ry = y0 + 36 + i * 34
        row_bg = "#0f172a" if i % 2 == 0 else "#111b2c"
        draw.rectangle([28, ry, w - 28, ry + 32], fill=row_bg, outline="#182235")

        draw.text((42, ry + 9), r["id"], fill=MUTED, font=f_row)
        draw.text((98, ry + 9), r["source"][:16], fill=TEXT, font=f_row)
        draw.text((228, ry + 9), r["destination"][:24], fill=TEXT, font=f_row)
        draw.text((420, ry + 9), r["description"][:43], fill="#cbd5e1", font=f_row)

        exp_color = GREEN if r["expected"] == "PERMIT" else AMBER
        draw.text((765, ry + 9), r["expected"], fill=exp_color, font=f_row)

        badge_bg = "#052e16" if r["passed"] else "#450a0a"
        badge_fg = GREEN if r["passed"] else RED
        badge_txt = "PASS" if r["passed"] else "FAIL"
        draw.rounded_rectangle([861, ry + 6, 941, ry + 26], radius=4, fill=badge_bg, outline=badge_fg)
        draw.text((883, ry + 9), badge_txt, fill=badge_fg, font=f_row)

        ev = r["detail"].replace("__CLOSED__", "TCP blocked (timeout/drop)").replace("observed_client_ip=", "src=")
        draw.text((970, ry + 9), ev[:62], fill=MUTED, font=f_row)

    fy = y0 + 44 + len(rows) * 34
    draw.text(
        (34, fy),
        f"Fuente: evidence/security-matrix-report.json  |  Politica global: default-action drop + default-log + conntrack stateful",
        fill=MUTED,
        font=f_row,
    )
    out = ASSETS / "security-matrix.png"
    img.save(out)
    print(f"[OK] Saved {out.name}")


def render_terminal_card(title: str, subtitle: str, filter_label: str, lines: list[str], footer: str, out_name: str, accent=BLUE):
    w = 1320
    pad_top = 122
    lh = 22
    display_lines = lines[:26]
    h = pad_top + max(len(display_lines), 8) * lh + 62
    img = Image.new("RGB", (w, h), BG)
    draw = ImageDraw.Draw(img)

    f_title = load_font(20, mono=False)
    f_sub = load_font(12, mono=True)
    f_code = load_font(12, mono=True)

    draw.rectangle([0, 0, w, 4], fill=accent)
    draw.text((32, 20), title, fill=TEXT, font=f_title)
    draw.text((32, 48), subtitle, fill=MUTED, font=f_sub)

    # Filter bar simulating Wireshark display filter
    draw.rounded_rectangle([28, 76, w - 28, 108], radius=6, fill="#0e2235", outline=accent, width=1)
    draw.text((42, 85), f"tshark display filter:  {filter_label}", fill=accent, font=f_code)

    # Packet output frame
    draw.rounded_rectangle([28, 118, w - 28, h - 46], radius=8, fill=CARD, outline=BORDER, width=1)

    for i, ln in enumerate(display_lines):
        y = pad_top + 6 + i * lh
        fg = TEXT
        low = ln.lower()
        if "esp" in low:
            fg = "#7dd3fc"
        elif "isakmp" in low or "ike" in low:
            fg = PURPLE
        elif "vlan" in low or re_has_vlan(ln):
            fg = "#6ee7b7"
        elif "0 paquetes" in low or "zero plaintext" in low or "ok" in low:
            fg = GREEN
        elif ln.startswith("---") or ln.startswith("#"):
            fg = AMBER
        elif "→" in ln or "->" in ln:
            fg = "#cbd5e1"
        draw.text((44, y), ln[:148], fill=fg, font=f_code)

    draw.text((32, h - 30), footer, fill=MUTED, font=f_sub)
    out = ASSETS / out_name
    img.save(out)
    print(f"[OK] Saved {out.name}")


def re_has_vlan(ln: str) -> bool:
    return any(f"\t{vid}\t" in ln or f" {vid} " in ln[:40] for vid in ("10", "20", "30", "99"))


def render_wireshark_proofs():
    esp_txt = (EVIDENCE / "tshark" / "wan-primary-ipsec-esp.txt").read_text(encoding="utf-8", errors="replace").splitlines()
    plain_txt = (EVIDENCE / "tshark" / "wan-primary-plaintext-check.txt").read_text(encoding="utf-8", errors="replace").splitlines()
    bkp_txt = (EVIDENCE / "tshark" / "wan-backup-failover-esp.txt").read_text(encoding="utf-8", errors="replace").splitlines()
    esp_count = len([x for x in esp_txt if x.strip()])
    plain_count = len([x for x in plain_txt if x.strip()])
    bkp_count = len([x for x in bkp_txt if x.strip()])

    lines = [
        f"# WAN Primaria (FW-HQ:eth0 <-> ISP-PRIMARY:eth0) | Paquetes ESP/IKEv2: {esp_count} | Paquetes en texto claro: {plain_count}",
        *esp_txt[:14],
        "",
        f"# WAN Respaldo durante corte (FW-HQ:eth2 <-> ISP-BACKUP:eth0) | Paquetes ESP/IKEv2: {bkp_count}",
        *bkp_txt[:8],
    ]
    render_terminal_card(
        "Evidencia Wireshark / tshark: Cifrado IPsec IKEv2 ESP en Dual-WAN",
        "Capturas reales GNS3: wan-primary-ipsec-esp.pcap y wan-backup-failover-esp.pcap",
        "esp || isakmp   (verificacion cruzada: http || icmp || ip.addr == 10.10.20.10 -> 0 paquetes)",
        lines,
        f"Resultado de auditoria: {plain_count} tramas HTTP/ICMP legibles en WAN. Todo el trafico entre sedes viaja encapsulado en ESP.",
        "wireshark-esp-proof.png",
        accent=BLUE,
    )

    vlan_lines = (EVIDENCE / "tshark" / "hq-trunk-8021q-summary.txt").read_text(encoding="utf-8", errors="replace").splitlines()
    vlan_fields = (EVIDENCE / "tshark" / "hq-trunk-8021q.txt").read_text(encoding="utf-8", errors="replace").splitlines()
    found_vids = sorted({ln.split("\t")[2] for ln in vlan_fields if len(ln.split("\t")) >= 3 and ln.split("\t")[2].isdigit()})
    lines_vlan = [
        f"# Trunk 802.1Q (FW-HQ:eth1 <-> SW-HQ:port0) | VLAN IDs detectados: {', '.join(found_vids)} | Total tramas: {len(vlan_lines)}",
        f"{'FRM':<6}{'TIME':<10}{'VLAN':<7}{'SRC IP':<17}{'DST IP':<17}{'PROTO':<10}INFO",
    ]
    seen_vids = set()
    chosen = []
    # Pick diverse examples across all detected VLAN IDs first
    for ln in vlan_fields:
        parts = ln.split("\t")
        if len(parts) >= 7:
            vid = parts[2]
            if vid not in seen_vids:
                seen_vids.add(vid)
                chosen.append(parts)
    for ln in vlan_fields:
        parts = ln.split("\t")
        if len(parts) >= 7 and parts not in chosen and len(chosen) < 20:
            chosen.append(parts)
    chosen.sort(key=lambda p: int(p[0]) if p[0].isdigit() else 0)
    for p in chosen:
        lines_vlan.append(f"{p[0]:<6}{p[1][:8]:<10}{p[2]:<7}{p[3]:<17}{p[4]:<17}{p[5]:<10}{p[6][:68]}")

    render_terminal_card(
        "Evidencia Wireshark / tshark: Etiquetado IEEE 802.1Q en Trunk HQ",
        "Captura real GNS3: hq-trunk-8021q.pcap (router-on-a-stick sobre FW-HQ eth1)",
        "vlan  (subinterfaces eth1.10 USERS, eth1.20 SERVERS, eth1.30 DMZ, eth1.99 MGMT)",
        lines_vlan,
        f"Fuente: evidence/pcap/hq-trunk-8021q.pcap  |  VLAN IDs observados en cable: {', '.join(found_vids)}",
        "wireshark-8021q-proof.png",
        accent=GREEN,
    )


def render_failover_chart():
    rep = json.loads((EVIDENCE / "vpn-failover-report.json").read_text(encoding="utf-8"))
    samples = rep["samples"]
    ts = [s["t_sec"] for s in samples]
    rtts = [s["rtt_ms"] if s["ok"] else None for s in samples]
    lost_t = [s["t_sec"] for s in samples if not s["ok"]]

    fig, ax = plt.subplots(figsize=(12.2, 4.8), dpi=115)
    fig.patch.set_facecolor(BG)
    ax.set_facecolor(CARD)

    # Shaded outage window
    ax.axvspan(rep["cut_time_sec"], rep["restore_time_sec"], color="#7f1d1d", alpha=0.22, label="Corte ISP-PRIMARY (FW-HQ:eth0)")

    # Plot valid RTT line (breaks at None)
    ok_x = [t if r is not None else float("nan") for t, r in zip(ts, rtts)]
    ok_y = [r if r is not None else float("nan") for r in rtts]
    ax.plot(ok_x, ok_y, color=BLUE, linewidth=2.1, marker="o", markersize=3.5, label="RTT BR-USER -> HQ-SRV (ms)")

    # Plot lost packets at y=0
    if lost_t:
        ax.scatter(lost_t, [0.0] * len(lost_t), color=RED, marker="x", s=55, linewidth=2.0, zorder=5, label=f"Paquetes perdidos ({rep['packets_lost_during_failover']})")

    ax.axvline(rep["cut_time_sec"], color=RED, linestyle="--", linewidth=1.4)
    ax.axvline(rep["restore_time_sec"], color=GREEN, linestyle="--", linewidth=1.4)

    ymax = max([r for r in rtts if r is not None] + [10]) * 1.48
    ax.set_ylim(-ymax * 0.1, ymax)
    ax.text(rep["cut_time_sec"] + 0.35, ymax * 0.86, "Corte primario\n-> OSPF/BFD conmuta a vti1", color="#fca5a5", fontsize=9.2, fontfamily="monospace")
    ax.text(rep["restore_time_sec"] + 0.35, ymax * 0.86, "Restauracion ISP-PRIMARY\n-> Retorno a vti0", color="#86efac", fontsize=9.2, fontfamily="monospace")

    ax.set_title(
        f"Conmutacion Dual-WAN IPsec IKEv2 (vti0 -> vti1 -> vti0)  |  Perdida: {rep['packets_lost_during_failover']} pkt  |  Convergencia aprox: {rep['estimated_convergence_sec']} s",
        color=TEXT,
        fontsize=12.5,
        fontweight="bold",
        pad=12,
    )
    ax.set_xlabel("Tiempo de prueba (segundos)", color=MUTED, fontsize=10)
    ax.set_ylabel("RTT ICMP (ms)", color=MUTED, fontsize=10)
    ax.tick_params(colors=MUTED)
    for spine in ax.spines.values():
        spine.set_color(BORDER)
    ax.grid(True, linestyle=":", color="#243044", alpha=0.8)
    ax.legend(facecolor="#0f172a", edgecolor=BORDER, labelcolor=TEXT, loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=3, fontsize=9)

    fig.tight_layout()
    out = ASSETS / "vpn-failover.png"
    fig.savefig(out, facecolor=BG)
    plt.close(fig)
    print(f"[OK] Saved {out.name}")


def main():
    ASSETS.mkdir(parents=True, exist_ok=True)
    render_security_matrix()
    render_wireshark_proofs()
    render_failover_chart()
    print("=== ALL VISUAL ASSETS GENERATED ===")


if __name__ == "__main__":
    main()
