<p align="center">
  <img src="docs/assets/banner.svg" alt="Enterprise Multi-Site VyOS 1.5 ZBF and Dual-WAN IPsec VPN" width="100%">
</p>

<p align="center">
  <a href="https://github.com/angelol2003l-glitch/enterprise-multisite-vyos-vpn/actions/workflows/validate-lab.yml"><img src="https://github.com/angelol2003l-glitch/enterprise-multisite-vyos-vpn/actions/workflows/validate-lab.yml/badge.svg" alt="Validate Lab Configs"></a>
  <img src="https://img.shields.io/badge/VyOS-1.5%20Rolling-0ea5e9?style=flat-square" alt="VyOS 1.5">
  <img src="https://img.shields.io/badge/IPsec-IKEv2%20AES--256--GCM-10b981?style=flat-square" alt="IPsec IKEv2">
  <img src="https://img.shields.io/badge/Security%20Matrix-20%2F20%20PASS-22c55e?style=flat-square" alt="20/20 PASS">
  <img src="https://img.shields.io/badge/License-MIT-64748b?style=flat-square" alt="MIT License">
</p>

Laboratorio empresarial multi-sede en GNS3 con dos firewalls **VyOS 1.5** (`nftables` Zone-Based Firewall en modo `default-drop`), segmentacion IEEE 802.1Q en seis VLANs, publicacion de DMZ por DNAT, salida local a Internet con SNAT, registro Syslog centralizado de descartes y dos tuneles **IPsec IKEv2 VTI** simultaneos sobre dos ISPs simulados (`OSPFv2 + BFD`).

## Arquitectura

<p align="center">
  <img src="docs/assets/topology.svg" alt="Topologia Multi-Sede VyOS 1.5 Dual-WAN" width="100%">
</p>

El enlace principal entre sedes (`vti0`, `172.31.255.0/30`) corre sobre `ISP-PRIMARY` con costo OSPF `10`. El enlace de respaldo (`vti1`, `172.31.255.4/30`) corre sobre `ISP-BACKUP` con costo OSPF `100`. Ambos tuneles usan IKEv2 con `aes256gcm128`, `sha256`, `dh-group 19`, PFS, MTU `1436` y ajuste de MSS TCP a `1360`. BFD (`300 ms x 3`, timeout `900 ms`) detecta caidas en menos de un segundo.

La red de invitados de sucursal (`BR-GUEST`, `10.20.50.0/24`) queda aislada en la zona `GUEST` y fuera de los anuncios OSPF, de modo que `FW-HQ` no tiene ruta hacia ella.

## Resultados medidos en vivo

| Metrica | Valor medido | Fuente |
| --- | --- | --- |
| Matriz de seguridad (`PERMIT` y `DENY`) | 20/20 conforme a politica | [security-matrix-report.json](evidence/security-matrix-report.json) |
| Eventos de descarte enviados por Syslog UDP/514 | 27 lineas de `FW-HQ` y `FW-BRANCH` | [firewall-drop-logs.txt](evidence/firewall-drop-logs.txt) |
| Ruta `10.20.50.0/24` (`BR-GUEST`) en `FW-HQ` | Ausente (`guest_route_absent_on_hq: true`) | [security-matrix-report.json](evidence/security-matrix-report.json) |
| Perdida al cortar `ISP-PRIMARY eth0` | 1 paquete ICMP | [vpn-failover-report.json](evidence/vpn-failover-report.json) |
| Convergencia hacia `vti1` | ~1.33 s (y retorno automatico a `vti0`) | [vpn-failover-report.json](evidence/vpn-failover-report.json) |
| Trafico HTTP/ICMP en texto claro sobre WAN | 0 paquetes | [wan-primary-plaintext-check.txt](evidence/tshark/wan-primary-plaintext-check.txt) |
| Paquetes `ESP`/`ISAKMP` capturados (PRI / BKP) | 105 / 130 | [tshark logs](evidence/tshark) |
| Tramas IEEE 802.1Q capturadas en `FW-HQ:eth1` | 80 (VLAN IDs `10, 20, 30, 99`) | [hq-trunk-8021q.txt](evidence/tshark/hq-trunk-8021q.txt) |

## Matriz de seguridad

<p align="center">
  <img src="docs/assets/security-matrix.png" alt="Matriz de seguridad 20 de 20 pruebas en vivo" width="100%">
</p>

## Conmutacion Dual-WAN IPsec (vti0 -> vti1 -> vti0)

<p align="center">
  <img src="docs/assets/vpn-failover.png" alt="Grafica de conmutacion Dual-WAN IPsec" width="100%">
</p>

## Evidencia Wireshark y tshark

<p align="center">
  <img src="docs/assets/wireshark-esp-proof.png" alt="Captura ESP cifrada en WAN primaria y respaldo" width="100%">
</p>

<p align="center">
  <img src="docs/assets/wireshark-8021q-proof.png" alt="Captura IEEE 802.1Q en trunk HQ" width="100%">
</p>

## Plan de direccionamiento resumido

| Segmento | VLAN | Prefijo | Zona | Rol |
| --- | --- | --- | --- | --- |
| HQ Users | 10 | `10.10.10.0/24` | `USERS` | Estaciones corporativas sede central |
| HQ Servers | 20 | `10.10.20.0/24` | `SERVERS` | App `:8080`, DB `:5432`, SSH `:22`, Syslog `:514` |
| HQ DMZ | 30 | `10.10.30.0/24` | `DMZ` | Portal web `:80` expuesto via DNAT `203.0.113.2:80` |
| HQ Mgmt | 99 | `10.10.99.0/24` | `MGMT` | Bastion unico para SSH administrativo |
| Branch Users | 40 | `10.20.40.0/24` | `USERS` | Estaciones remotas con acceso por VPN |
| Branch Guest | 50 | `10.20.50.0/24` | `GUEST` | Solo Internet (sin OSPF ni acceso interno) |
| WAN Primario / Respaldo | N/A | `203.0.113.0/30`, `.4/30`, `198.51.100.0/30`, `.4/30` | `WAN` | Direccionamiento RFC 5737 aislado por ISP |
| Tuneles VTI | N/A | `172.31.255.0/30` (`vti0`), `.4/30` (`vti1`) | `VPN` | OSPFv2 Area 0 con BFD |

## Estructura del repositorio

```text
configs/
  fw-hq/          config.commands y config.boot exportados de VyOS 1.5
  fw-branch/      config.commands y config.boot exportados de VyOS 1.5
  isp-primary/    configuracion de referencia ISP principal (FRR)
  isp-backup/     configuracion de referencia ISP respaldo (FRR)
docs/
  addressing-plan.md
  firewall-matrix.md
  wireshark-analysis.md
  assets/         banner SVG, topologia SVG y graficas PNG
evidence/
  pcap/           4 capturas reales tomadas desde enlaces GNS3
  tshark/         salidas de diseccion tshark
  *.json / *.md / *.txt
scripts/
  deploy_topology.py        despliegue en GNS3 via REST API
  verify_security_matrix.py suite de 20 pruebas y recoleccion Syslog
  test_vpn_failover.py      corte de ISP primario y medicion de convergencia
  capture_evidence.py       capturas .pcap y analisis tshark
  render_visuals.py         generacion de graficas oscuras
  validate_configs.py       validador estatico ejecutado en GitHub Actions
```

## Validacion y reproduccion

```powershell
# Validacion estatica completa (la misma que corre en CI)
python scripts/validate_configs.py --strict

# Despliegue y pruebas sobre el servidor GNS3 local
python scripts/deploy_topology.py
python scripts/verify_security_matrix.py
python scripts/test_vpn_failover.py
python scripts/capture_evidence.py
python scripts/render_visuals.py
```

Las configuraciones de ejemplo usan una llave precompartida exclusiva de laboratorio (`CorpLab-IPsec-2026!`) y bloques RFC 5737. Para un entorno real, reemplaza la PSK por certificados X.509 o una clave gestionada fuera del repositorio.

## Documentacion detallada

- [Plan de direccionamiento IP y VLANs](docs/addressing-plan.md)
- [Matriz de firewall por zonas y logs Syslog](docs/firewall-matrix.md)
- [Analisis de capturas Wireshark y tshark](docs/wireshark-analysis.md)
- [Estado operacional VyOS (IPsec SA, OSPF, BFD)](evidence/vyos-operational-state.txt)

## Licencia

Distribuido bajo licencia [MIT](LICENSE).
