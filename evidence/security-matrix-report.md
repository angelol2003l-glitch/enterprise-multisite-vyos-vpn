# Reporte de matriz de seguridad en vivo

Fecha UTC: `2026-12-28T02:38:51.149317+00:00`  
Resultado global: **20/20** pruebas conforme a la politica  
Ruta `10.20.50.0/24` (`BR-GUEST`) ausente en `FW-HQ`: `True`  
Lineas Syslog de eventos firewall recibidas en `HQ-SRV`: `27`

| ID | Origen | Destino | Esperado | Real | Estado | Evidencia |
| --- | --- | --- | --- | --- | --- | --- |
| T01 | `HQ-USER` | `HQ-SRV:8080` | PERMIT | PERMIT | PASS | HQ-SRV App OK (10.10.20.10:8080) |
| T02 | `HQ-USER` | `HQ-DMZ:80` | PERMIT | PERMIT | PASS | HQ-DMZ Public Web Portal OK (10.10.30.10:80) |
| T03 | `HQ-USER` | `EXT-CLIENT:80` | PERMIT | PERMIT | PASS | EXT-WEB OK (192.0.2.10:80) / observed_client_ip=203.0.113.2 |
| T04 | `HQ-MGMT` | `HQ-SRV:22` | PERMIT | PERMIT | PASS | SSH-2.0-OpenSSH_9.6 HQ-SRV-ADMIN |
| T05 | `HQ-MGMT` | `FW-HQ:22` | PERMIT | PERMIT | PASS | SSH-2.0-OpenSSH_9.2p1 |
| T06 | `HQ-MGMT` | `FW-BRANCH:22` | PERMIT | PERMIT | PASS | SSH-2.0-OpenSSH_9.2p1 |
| T07 | `EXT-CLIENT` | `203.0.113.2:80` | PERMIT | PERMIT | PASS | HQ-DMZ Public Web Portal OK (10.10.30.10:80) |
| T08 | `BR-USER` | `HQ-SRV:8080/5432` | PERMIT | PERMIT | PASS | HTTP=True DB=True (HQ-DB-READY (PostgreSQL mock 10.10.20.10:5432)) |
| T09 | `BR-USER` | `HQ-DMZ:80` | PERMIT | PERMIT | PASS | HQ-DMZ Public Web Portal OK (10.10.30.10:80) |
| T10 | `BR-GUEST` | `EXT-CLIENT:80` | PERMIT | PERMIT | PASS | EXT-WEB OK (192.0.2.10:80) / observed_client_ip=198.51.100.2 |
| T11 | `HQ-USER` | `HQ-SRV:22` | DENY | DENY | PASS | __CLOSED__ |
| T12 | `HQ-USER` | `HQ-SRV:5432` | DENY | DENY | PASS | __CLOSED__ |
| T13 | `HQ-USER` | `HQ-MGMT (ICMP)` | DENY | DENY | PASS | 100% packet loss |
| T14 | `HQ-DMZ` | `HQ-SRV:8080` | DENY | DENY | PASS | __CLOSED__ |
| T15 | `HQ-DMZ` | `HQ-USER (ICMP)` | DENY | DENY | PASS | 100% packet loss |
| T16 | `EXT-CLIENT` | `203.0.113.2:22` | DENY | DENY | PASS | __CLOSED__ |
| T17 | `BR-USER` | `HQ-USER (ICMP)` | DENY | DENY | PASS | 100% packet loss |
| T18 | `BR-USER` | `FW-BRANCH:22` | DENY | DENY | PASS | __CLOSED__ |
| T19 | `BR-GUEST` | `BR-USER (ICMP)` | DENY | DENY | PASS | 100% packet loss |
| T20 | `BR-GUEST` | `HQ-SRV:8080` | DENY | DENY | PASS | __CLOSED__ |
