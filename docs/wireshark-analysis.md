# Analisis de capturas con Wireshark y tshark

Las cuatro capturas `.pcap` se tomaron directamente sobre los enlaces de GNS3 mediante la API de captura de enlaces y se analizaron con `tshark`.

| Archivo | Enlace capturado | Tamano | Que demuestra |
| --- | --- | --- | --- |
| [wan-primary-ipsec-esp.pcap](../evidence/pcap/wan-primary-ipsec-esp.pcap) | `FW-HQ:eth0` <-> `ISP-PRIMARY:eth0` | 15,588 B | 105 paquetes `ESP` entre `198.51.100.2` y `203.0.113.2`; 0 paquetes HTTP/ICMP legibles |
| [wan-backup-failover-esp.pcap](../evidence/pcap/wan-backup-failover-esp.pcap) | `FW-HQ:eth2` <-> `ISP-BACKUP:eth0` | 18,802 B | 130 paquetes `ESP` / `ISAKMP` durante el corte de la WAN primaria |
| [hq-trunk-8021q.pcap](../evidence/pcap/hq-trunk-8021q.pcap) | `FW-HQ:eth1` <-> `SW-HQ:port0` | 8,414 B | 80 tramas IEEE 802.1Q etiquetadas con VLAN ID `10`, `20`, `30` y `99` |
| [wan-nat-dnat.pcap](../evidence/pcap/wan-nat-dnat.pcap) | `ISP-PRIMARY:eth2` <-> `EXT-CLIENT:eth0` | 3,209 B | 30 tramas HTTP/TCP de SNAT (`203.0.113.2`, `198.51.100.2`) y DNAT (`203.0.113.2:80`) |

## 1. Cifrado ESP en WAN primaria y verificacion de fuga cero

Al enviar `ping` y peticiones HTTP desde `BR-USER` (`10.20.40.10`) hacia `HQ-SRV` (`10.10.20.10:8080`) y `HQ-DMZ` (`10.10.30.10:80`), el enlace publico solo muestra paquetes `ESP` con SPI `0xc0f8b3d5` y `0xc7508a91`:

```text
    1   0.000000 198.51.100.2 -> 203.0.113.2  ESP 122 ESP (SPI=0xc0f8b3d5)
    2   0.121921  203.0.113.2 -> 198.51.100.2 ESP 122 ESP (SPI=0xc7508a91)
    6   0.580268  203.0.113.2 -> 198.51.100.2 ESP 138 ESP (SPI=0xc7508a91)
```

El filtro cruzado `http || icmp || ip.addr == 10.10.20.10 || ip.addr == 10.20.40.10` devuelve 0 paquetes ([wan-primary-plaintext-check.txt](../evidence/tshark/wan-primary-plaintext-check.txt)). Ni las direcciones internas RFC 1918 ni el contenido HTTP salen en texto claro por el proveedor.

## 2. Trafico cifrado sobre WAN de respaldo durante el corte

Con `ISP-PRIMARY eth0` caido, `BR-USER` vuelve a consultar `HQ-SRV` y la captura en `FW-HQ:eth2` registra 130 paquetes `ESP` e `ISAKMP` con nuevos SPI (`0xcc2368e0` y `0xc20546f7`), confirmando que el trafico de contingencia conserva el mismo cifrado AES-256-GCM sobre `vti1`. Salida completa en [wan-backup-failover-esp.txt](../evidence/tshark/wan-backup-failover-esp.txt).

## 3. Etiquetado IEEE 802.1Q en el trunk de sede central

La captura en `FW-HQ:eth1` muestra las cuatro VLANs de la sede central cruzando el mismo enlace fisico (router-on-a-stick):

```text
1	0.000000000	10	10.10.10.10	10.10.20.10	ICMP	Echo (ping) request  id=0x0195, seq=0/0, ttl=64
2	0.000969000	20	10.10.10.10	10.10.20.10	ICMP	Echo (ping) request  id=0x0195, seq=0/0, ttl=63
5	0.276963000	30			ARP	Who has 10.10.30.10? Tell 10.10.30.1
51	1.408908000	99	10.10.99.10	10.10.20.10	ICMP	Echo (ping) request  id=0x017a, seq=0/0, ttl=64
67	2.421319000	20	10.10.20.10	10.10.99.10	SSH	Server: Protocol (SSH-2.0-OpenSSH_9.6 HQ-SRV-ADMIN)
75	2.683156000	20	10.20.40.10	10.10.20.10	ICMP	Echo (ping) request  id=0x037d, seq=0/0, ttl=62
```

En la trama 75 se aprecia el paquete de `BR-USER` (`10.20.40.10`) entrando ya descifrado a la VLAN 20 con `ttl=62` tras cruzar `FW-BRANCH` y `FW-HQ`. Listado completo en [hq-trunk-8021q.txt](../evidence/tshark/hq-trunk-8021q.txt).

## 4. SNAT saliente y DNAT hacia la DMZ

En el segmento externo (`EXT-CLIENT`), `tshark` confirma las tres traducciones ([wan-nat-dnat.txt](../evidence/tshark/wan-nat-dnat.txt)):

- Tramas 1 a 10: `HQ-USER` sale enmascarado como `203.0.113.2` hacia `192.0.2.10:80`.
- Tramas 11 a 20: `BR-GUEST` sale enmascarado como `198.51.100.2` hacia `192.0.2.10:80`.
- Tramas 21 a 30: `EXT-CLIENT` pide `http://203.0.113.2/` y recibe `HTTP/1.1 200 OK` desde `HQ-DMZ` (`10.10.30.10:80`).

## Comandos para reproducir el analisis

```powershell
tshark -r evidence/pcap/wan-primary-ipsec-esp.pcap -Y "esp || isakmp"
tshark -r evidence/pcap/wan-primary-ipsec-esp.pcap -Y "http || icmp || ip.addr == 10.10.20.10 || ip.addr == 10.20.40.10"
tshark -r evidence/pcap/wan-backup-failover-esp.pcap -Y "esp || isakmp"
tshark -r evidence/pcap/hq-trunk-8021q.pcap -Y "vlan"
tshark -r evidence/pcap/wan-nat-dnat.pcap -Y "http || tcp.port == 80"
```
