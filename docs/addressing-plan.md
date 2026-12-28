# Plan de direccionamiento IP y VLANs

La red empresarial separa el trafico por sede y funcion usando direcciones privadas RFC 1918 para LAN, bloques publicos de documentacion RFC 5737 para la WAN simulada y un bloque CGNAT RFC 6598 para el enlace de transito entre proveedores. Ninguna subred se solapa.

## Inventario de nodos

| Nodo | Plataforma | Rol | Interfaces clave |
| --- | --- | --- | --- |
| `FW-HQ` | VyOS 1.5 (QEMU) | Firewall ZBF, router inter-VLAN, VPN hub | `eth0`, `eth1` (trunk), `eth2`, `vti0`, `vti1` |
| `FW-BRANCH` | VyOS 1.5 (QEMU) | Firewall ZBF, router inter-VLAN, VPN spoke | `eth0`, `eth1` (trunk), `eth2`, `vti0`, `vti1` |
| `ISP-PRIMARY` | FRR 10.2.6 (Docker) | Proveedor principal y acceso a Internet simulado | `eth0`, `eth1`, `eth2`, `eth3` |
| `ISP-BACKUP` | FRR 10.2.6 (Docker) | Proveedor secundario de contingencia | `eth0`, `eth1`, `eth2` |
| `SW-HQ` | GNS3 Ethernet Switch | Conmutacion 802.1Q sede central | Puerto 0 trunk, puertos 1 a 4 acceso |
| `SW-BRANCH` | GNS3 Ethernet Switch | Conmutacion 802.1Q sucursal | Puerto 0 trunk, puertos 1 y 2 acceso |
| `HQ-USER` | Alpine Linux | Estacion corporativa sede central | `eth0` (VLAN 10) |
| `HQ-SRV` | Alpine Linux | Servidor interno (`:8080`, `:5432`, `:22`, Syslog `:514`) | `eth0` (VLAN 20) |
| `HQ-DMZ` | Alpine Linux | Servidor web publicado por DNAT (`:80`) | `eth0` (VLAN 30) |
| `HQ-MGMT` | Alpine Linux | Bastion de administracion SSH | `eth0` (VLAN 99) |
| `BR-USER` | Alpine Linux | Estacion corporativa sucursal | `eth0` (VLAN 40) |
| `BR-GUEST` | Alpine Linux | Red de invitados aislada (sin OSPF) | `eth0` (VLAN 50) |
| `EXT-CLIENT` | Alpine Linux | Cliente y servidor web externo (`:80`) | `eth0` (WAN) |

## Subredes por segmento

| Segmento | Zona firewall | VLAN | Prefijo | Gateway / extremos | Uso |
| --- | --- | --- | --- | --- | --- |
| HQ Users | `USERS` | 10 | `10.10.10.0/24` | `10.10.10.1` (`FW-HQ eth1.10`) | Estaciones corporativas HQ |
| HQ Servers | `SERVERS` | 20 | `10.10.20.0/24` | `10.10.20.1` (`FW-HQ eth1.20`) | Aplicacion interna, DB simulada, Syslog |
| HQ DMZ | `DMZ` | 30 | `10.10.30.0/24` | `10.10.30.1` (`FW-HQ eth1.30`) | Portal web expuesto mediante DNAT |
| HQ Management | `MGMT` | 99 | `10.10.99.0/24` | `10.10.99.1` (`FW-HQ eth1.99`) | Unico origen permitido para SSH |
| Branch Users | `USERS` | 40 | `10.20.40.0/24` | `10.20.40.1` (`FW-BRANCH eth1.40`) | Estaciones remotas con acceso por VPN |
| Branch Guest | `GUEST` | 50 | `10.20.50.0/24` | `10.20.50.1` (`FW-BRANCH eth1.50`) | Invitados con salida exclusiva a Internet |
| WAN HQ Primario | `WAN` | N/A | `203.0.113.0/30` | `.1` `ISP-PRIMARY` / `.2` `FW-HQ` | Transporte IPsec primario y DNAT DMZ |
| WAN HQ Respaldo | `WAN` | N/A | `203.0.113.4/30` | `.5` `ISP-BACKUP` / `.6` `FW-HQ` | Transporte IPsec de contingencia |
| WAN Branch Primario | `WAN` | N/A | `198.51.100.0/30` | `.1` `ISP-PRIMARY` / `.2` `FW-BRANCH` | Transporte IPsec primario y SNAT local |
| WAN Branch Respaldo | `WAN` | N/A | `198.51.100.4/30` | `.5` `ISP-BACKUP` / `.6` `FW-BRANCH` | Transporte IPsec de contingencia |
| Internet simulado | `WAN` | N/A | `192.0.2.0/24` | `.1` `ISP-PRIMARY` / `.10` `EXT-CLIENT` | Pruebas SNAT, DNAT y navegacion |
| Transito inter-ISP | N/A | N/A | `100.64.0.0/30` | `.1` `ISP-PRIMARY` / `.2` `ISP-BACKUP` | Retorno de `192.0.2.0/24` por ISP respaldo |
| Tunel IPsec `vti0` | `VPN` | N/A | `172.31.255.0/30` | `.1` `FW-HQ` / `.2` `FW-BRANCH` | OSPF Area 0, costo 10, BFD, MTU 1436 |
| Tunel IPsec `vti1` | `VPN` | N/A | `172.31.255.4/30` | `.5` `FW-HQ` / `.6` `FW-BRANCH` | OSPF Area 0, costo 100, BFD, MTU 1436 |

## Aislamiento en el plano de enrutamiento

Las rutas de `10.10.10.0/24`, `10.10.20.0/24`, `10.10.30.0/24`, `10.10.99.0/24` y `10.20.40.0/24` se intercambian por OSPFv2 Area 0 sobre `vti0` y `vti1`. La subred `10.20.50.0/24` (`BR-GUEST`) queda fuera de la declaracion OSPF a proposito: `FW-HQ` no tiene ruta hacia ella ni siquiera en caso de una regla mal escrita.

En el plano WAN, `ISP-PRIMARY` y `ISP-BACKUP` solo intercambian rutas hacia `192.0.2.0/24` y hacia los bloques de retorno de SNAT (`203.0.113.4/30` y `198.51.100.4/30`). Los pares `/32` de cada tunel IPsec quedan fijados a su proveedor correspondiente (`203.0.113.1` para `vti0` y `203.0.113.5` para `vti1`), de modo que cada tunel atraviesa fisicamente un solo ISP.
