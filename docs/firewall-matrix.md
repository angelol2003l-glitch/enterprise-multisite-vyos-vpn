# Matriz de firewall por zonas y registro de descartes

Ambos equipos VyOS 1.5 aplican firewall basado en zonas sobre `nftables` con politica global `default-action drop` y `default-log`. El seguimiento de conexiones queda definido una sola vez a nivel global: los estados `established` y `related` se aceptan, y los paquetes `invalid` se descartan con log.

## Zonas definidas

En `FW-HQ` existen siete zonas (`LOCAL`, `WAN`, `VPN`, `USERS`, `SERVERS`, `DMZ`, `MGMT`). En `FW-BRANCH` existen cinco (`LOCAL`, `WAN`, `VPN`, `USERS`, `GUEST`). Ninguna pareja de zonas tiene trafico permitido por defecto.

## Reglas inter-zona

| Firewall | Origen | Destino | Ruleset | Trafico permitido |
| --- | --- | --- | --- | --- |
| `FW-HQ` | `USERS` | `SERVERS` | `HQ-USERS-TO-SRV` | TCP `8080`, ICMP (`22` y `5432` descartados) |
| `FW-HQ` | `USERS` | `DMZ` | `HQ-USERS-TO-DMZ` | TCP `80,443`, ICMP |
| `FW-HQ` | `USERS` | `WAN` | `HQ-USERS-TO-WAN` | TCP `80,443`, UDP `53`, ICMP |
| `FW-HQ` | `MGMT` | `LOCAL`, `SERVERS`, `DMZ`, `VPN` | `MGMT-ADMIN` | TCP `22`, ICMP desde `10.10.99.0/24` |
| `FW-HQ` | `WAN` | `DMZ` | `WAN-TO-DMZ` | TCP `80` hacia `10.10.30.10` (post-DNAT) |
| `FW-HQ` | `WAN` | `LOCAL` | `WAN-TO-LOCAL` | UDP `500,4500` y `ESP` solo desde `198.51.100.2` y `198.51.100.6`; ICMP desde gateways ISP |
| `FW-HQ` | `LOCAL` | `WAN` | `LOCAL-TO-WAN` | UDP `500,4500`, `ESP`, ICMP |
| `FW-HQ` | `LOCAL` | `VPN` | `VPN-CONTROL` | `OSPF` (89), UDP `3784,4784` (BFD), ICMP |
| `FW-HQ` | `VPN` | `LOCAL` | `VPN-CONTROL` | `OSPF` (89), UDP `3784,4784` (BFD), ICMP |
| `FW-HQ` | `LOCAL` | `SERVERS` | `LOCAL-TO-SRV` | UDP `514` hacia `10.10.20.10` (Syslog), ICMP |
| `FW-HQ` | `VPN` | `SERVERS` | `VPN-TO-SRV` | TCP `8080,5432` e ICMP desde `10.20.40.0/24`; UDP `514` desde `172.31.255.0/24` |
| `FW-HQ` | `VPN` | `DMZ` | `VPN-TO-DMZ` | TCP `80,443`, ICMP desde `10.20.40.0/24` |
| `FW-HQ` | `DMZ` | cualquier zona | sin ruleset | Todo bloqueado para frenar movimiento lateral |
| `FW-BRANCH` | `USERS` | `VPN` | `BR-USERS-TO-VPN` | TCP `8080,5432` hacia `10.10.20.10`, TCP `80,443` hacia `10.10.30.10`, ICMP |
| `FW-BRANCH` | `USERS` | `WAN` | `LAN-TO-WAN` | TCP `80,443`, UDP `53`, ICMP |
| `FW-BRANCH` | `GUEST` | `WAN` | `LAN-TO-WAN` | TCP `80,443`, UDP `53`, ICMP |
| `FW-BRANCH` | `GUEST` | `USERS`, `VPN`, `LOCAL` | sin ruleset | Todo bloqueado y fuera de OSPF |
| `FW-BRANCH` | `VPN` | `LOCAL` | `VPN-TO-LOCAL` | `OSPF`, BFD, ICMP y TCP `22` solo desde `10.10.99.0/24` |
| `FW-BRANCH` | `LOCAL` | `VPN` | `LOCAL-TO-VPN` | `OSPF`, BFD, ICMP y UDP `514` hacia `10.10.20.10` |
| `FW-BRANCH` | `WAN` | `LOCAL` | `WAN-TO-LOCAL` | UDP `500,4500` y `ESP` solo desde `203.0.113.2` y `203.0.113.6`; ICMP desde gateways ISP |

## Politicas NAT

| Equipo | Tipo | Regla | Interfaz | Traduccion |
| --- | --- | --- | --- | --- |
| `FW-HQ` | SNAT | 100 / 110 | `eth0` / `eth2` | `10.10.0.0/16` -> `masquerade` |
| `FW-HQ` | DNAT | 10 | `eth0` | `203.0.113.2:80/tcp` -> `10.10.30.10:80/tcp` |
| `FW-BRANCH` | SNAT | 100 / 110 | `eth0` / `eth2` | `10.20.0.0/16` -> `masquerade` |

## Evidencia de Syslog centralizado

Tanto `FW-HQ` como `FW-BRANCH` reenvian sus eventos `kern` (nivel `notice` y superior) por UDP `514` hacia `HQ-SRV` (`10.10.20.10`). En el caso de `FW-BRANCH`, esos logs viajan cifrados dentro del tunel IPsec. La prueba automatizada capturo 27 eventos en [firewall-drop-logs.txt](../evidence/firewall-drop-logs.txt); este es un extracto real:

```text
FW-HQ kernel: [ipv4-NAM-HQ-USERS-TO-SRV-default-D]IN=eth1.10 OUT=eth1.20 SRC=10.10.10.10 DST=10.10.20.10 PROTO=TCP DPT=22
FW-HQ kernel: [ipv4-NAM-HQ-USERS-TO-SRV-default-D]IN=eth1.10 OUT=eth1.20 SRC=10.10.10.10 DST=10.10.20.10 PROTO=TCP DPT=5432
FW-HQ kernel: [-zone_MGMT-default-D]IN=eth1.10 OUT=eth1.99 SRC=10.10.10.10 DST=10.10.99.10 PROTO=ICMP
FW-HQ kernel: [-zone_SERVERS-default-D]IN=eth1.30 OUT=eth1.20 SRC=10.10.30.10 DST=10.10.20.10 PROTO=TCP DPT=8080
FW-HQ kernel: [ipv4-NAM-WAN-TO-LOCAL-default-D]IN=eth0 SRC=192.0.2.10 DST=203.0.113.2 PROTO=TCP DPT=22
FW-BRANCH kernel: [ipv4-NAM-BR-USERS-TO-VPN-default-D]IN=eth1.40 OUT=vti0 SRC=10.20.40.10 DST=10.10.10.10 PROTO=ICMP
FW-BRANCH kernel: [-zone_VPN-default-D]IN=eth1.50 OUT=vti0 SRC=10.20.50.10 DST=10.10.20.10 PROTO=TCP DPT=8080
```

El reporte completo de las 20 pruebas ejecutadas contra la topologia en vivo esta en [security-matrix-report.md](../evidence/security-matrix-report.md) y [security-matrix-report.json](../evidence/security-matrix-report.json).
