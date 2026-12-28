[?2004lfirewall {
    global-options {
        state-policy {
            established {
                action accept
            }
            invalid {
                action drop
                log
            }
            related {
                action accept
            }
        }
    }
    ipv4 {
        name HQ-USERS-TO-DMZ {
            default-action drop
            default-log
            rule 10 {
                action accept
                destination {
                    port 80,443
                }
                protocol tcp
            }
            rule 20 {
                action accept
                protocol icmp
            }
        }
        name HQ-USERS-TO-SRV {
            default-action drop
            default-log
            rule 10 {
                action accept
                description "Allow corporate HTTP app 8080"
                destination {
                    port 8080
                }
                protocol tcp
            }
            rule 20 {
                action accept
                description "Allow ICMP diagnostics"
                protocol icmp
            }
        }
        name HQ-USERS-TO-WAN {
            default-action drop
            default-log
            rule 10 {
                action accept
                destination {
                    port 80,443
                }
                protocol tcp
            }
            rule 20 {
                action accept
                destination {
                    port 53
                }
                protocol udp
            }
            rule 30 {
                action accept
                protocol icmp
            }
        }
        name LOCAL-TO-SRV {
            default-action drop
            default-log
            rule 10 {
                action accept
                description "Allow remote Syslog to HQ-SRV"
                destination {
                    address 10.10.20.10
                    port 514
                }
                protocol udp
            }
            rule 20 {
                action accept
                protocol icmp
            }
        }
        name LOCAL-TO-WAN {
            default-action drop
            default-log
            rule 10 {
                action accept
                destination {
                    port 500,4500
                }
                protocol udp
            }
            rule 20 {
                action accept
                protocol esp
            }
            rule 30 {
                action accept
                protocol icmp
            }
        }
        name MGMT-ADMIN {
            default-action drop
            default-log
            rule 10 {
                action accept
                description "Allow admin SSH from VLAN 99"
                destination {
                    port 22
                }
                protocol tcp
                source {
                    address 10.10.99.0/24
                }
            }
            rule 20 {
                action accept
                protocol icmp
                source {
                    address 10.10.99.0/24
                }
            }
        }
        name VPN-CONTROL {
            default-action drop
            default-log
            rule 10 {
                action accept
                description "Allow OSPF over VTI"
                protocol ospf
            }
            rule 20 {
                action accept
                description "Allow BFD single/multi-hop"
                destination {
                    port 3784,4784
                }
                protocol udp
            }
            rule 30 {
                action accept
                protocol icmp
            }
        }
        name VPN-TO-DMZ {
            default-action drop
            default-log
            rule 10 {
                action accept
                destination {
                    port 80,443
                }
                protocol tcp
                source {
                    address 10.20.40.0/24
                }
            }
            rule 20 {
                action accept
                protocol icmp
                source {
                    address 10.20.40.0/24
                }
            }
        }
        name VPN-TO-SRV {
            default-action drop
            default-log
            rule 10 {
                action accept
                description "Allow BR-USER to HQ App/DB"
                destination {
                    address 10.10.20.10
                    port 8080,5432
                }
                protocol tcp
                source {
                    address 10.20.40.0/24
                }
            }
            rule 20 {
                action accept
                protocol icmp
                source {
                    address 10.20.40.0/24
                }
            }
            rule 30 {
                action accept
                description "Allow Branch FW Syslog"
                destination {
                    address 10.10.20.10
                    port 514
                }
                protocol udp
                source {
                    address 172.31.255.0/24
                }
            }
        }
        name WAN-TO-DMZ {
            default-action drop
            default-log
            rule 10 {
                action accept
                description "Allow DNAT HTTP to HQ-DMZ"
                destination {
                    address 10.10.30.10
                    port 80
                }
                protocol tcp
            }
        }
        name WAN-TO-LOCAL {
            default-action drop
            default-log
            rule 10 {
                action accept
                description "Allow IKEv2 from Branch PRI"
                destination {
                    port 500,4500
                }
                protocol udp
                source {
                    address 198.51.100.2
                }
            }
            rule 11 {
                action accept
                description "Allow IKEv2 from Branch BKP"
                destination {
                    port 500,4500
                }
                protocol udp
                source {
                    address 198.51.100.6
                }
            }
            rule 20 {
                action accept
                description "Allow ESP from Branch PRI"
                protocol esp
                source {
                    address 198.51.100.2
                }
            }
            rule 21 {
                action accept
                description "Allow ESP from Branch BKP"
                protocol esp
                source {
                    address 198.51.100.6
                }
            }
            rule 30 {
                action accept
                description "Allow ICMP from ISP gateways"
                protocol icmp
                source {
                    address 203.0.113.1
                }
            }
            rule 31 {
                action accept
                protocol icmp
                source {
                    address 203.0.113.5
                }
            }
        }
    }
    zone DMZ {
        default-action drop
        default-log
        from MGMT {
            firewall {
                name MGMT-ADMIN
            }
        }
        from USERS {
            firewall {
                name HQ-USERS-TO-DMZ
            }
        }
        from VPN {
            firewall {
                name VPN-TO-DMZ
            }
        }
        from WAN {
            firewall {
                name WAN-TO-DMZ
            }
        }
        member {
            interface eth1.30
        }
    }
    zone LOCAL {
        default-action drop
        default-log
        from MGMT {
            firewall {
                name MGMT-ADMIN
            }
        }
        from VPN {
            firewall {
                name VPN-CONTROL
            }
        }
        from WAN {
            firewall {
                name WAN-TO-LOCAL
            }
        }
        local-zone
    }
    zone MGMT {
        default-action drop
        default-log
        member {
            interface eth1.99
        }
    }
    zone SERVERS {
        default-action drop
        default-log
        from LOCAL {
            firewall {
                name LOCAL-TO-SRV
            }
        }
        from MGMT {
            firewall {
                name MGMT-ADMIN
            }
        }
        from USERS {
            firewall {
                name HQ-USERS-TO-SRV
            }
        }
        from VPN {
            firewall {
                name VPN-TO-SRV
            }
        }
        member {
            interface eth1.20
        }
    }
    zone USERS {
        default-action drop
        default-log
        member {
            interface eth1.10
        }
    }
    zone VPN {
        default-action drop
        default-log
        from LOCAL {
            firewall {
                name VPN-CONTROL
            }
        }
        from MGMT {
            firewall {
                name MGMT-ADMIN
            }
        }
        member {
            interface vti0
            interface vti1
        }
    }
    zone WAN {
        default-action drop
        default-log
        from LOCAL {
            firewall {
                name LOCAL-TO-WAN
            }
        }
        from USERS {
            firewall {
                name HQ-USERS-TO-WAN
            }
        }
        member {
            interface eth0
            interface eth2
        }
    }
}
interfaces {
    ethernet eth0 {
        address 203.0.113.2/30
        description WAN-PRIMARY-ISP
        offload {
            gro
            gso
            sg
            tso
        }
    }
    ethernet eth1 {
        description LAN-802.1Q-TRUNK-SW-HQ
        vif 10 {
            address 10.10.10.1/24
            description VLAN10-USERS
        }
        vif 20 {
            address 10.10.20.1/24
            description VLAN20-SERVERS
        }
        vif 30 {
            address 10.10.30.1/24
            description VLAN30-DMZ
        }
        vif 99 {
            address 10.10.99.1/24
            description VLAN99-MGMT
        }
    }
    ethernet eth2 {
        address 203.0.113.6/30
        description WAN-BACKUP-ISP
    }
    ethernet eth3 {
    }
    loopback lo {
        address 10.255.0.1/32
    }
    vti vti0 {
        address 172.31.255.1/30
        description IPsec-VTI-PRIMARY
        ip {
            adjust-mss 1360
        }
        mtu 1436
    }
    vti vti1 {
        address 172.31.255.5/30
        description IPsec-VTI-BACKUP
        ip {
            adjust-mss 1360
        }
        mtu 1436
    }
}
nat {
    destination {
        rule 10 {
            description DNAT-WAN-TO-DMZ-HTTP
            destination {
                address 203.0.113.2
                port 80
            }
            inbound-interface {
                name eth0
            }
            protocol tcp
            translation {
                address 10.10.30.10
                port 80
            }
        }
    }
    source {
        rule 100 {
            description SNAT-HQ-WAN-PRIMARY
            outbound-interface {
                name eth0
            }
            source {
                address 10.10.0.0/16
            }
            translation {
                address masquerade
            }
        }
        rule 110 {
            description SNAT-HQ-WAN-BACKUP
            outbound-interface {
                name eth2
            }
            source {
                address 10.10.0.0/16
            }
            translation {
                address masquerade
            }
        }
    }
}
protocols {
    bfd {
        peer 172.31.255.2 {
            interval {
                multiplier 3
                receive 300
                transmit 300
            }
        }
        peer 172.31.255.6 {
            interval {
                multiplier 3
                receive 300
                transmit 300
            }
        }
    }
    ospf {
        interface eth1.10 {
            area 0
        }
        interface eth1.20 {
            area 0
        }
        interface eth1.30 {
            area 0
        }
        interface eth1.99 {
            area 0
        }
        interface vti0 {
            area 0
            bfd {
            }
            cost 10
            network point-to-point
            passive {
                disable
            }
        }
        interface vti1 {
            area 0
            bfd {
            }
            cost 100
            network point-to-point
            passive {
                disable
            }
        }
        parameters {
            router-id 10.255.0.1
        }
        passive-interface default
    }
    static {
        route 0.0.0.0/0 {
            next-hop 203.0.113.1 {
                distance 10
            }
            next-hop 203.0.113.5 {
                distance 20
            }
        }
        route 198.51.100.2/32 {
            next-hop 203.0.113.1 {
                distance 1
            }
        }
        route 198.51.100.6/32 {
            next-hop 203.0.113.5 {
                distance 1
            }
        }
    }
}
service {
    ntp {
        allow-client {
            address 127.0.0.0/8
            address 169.254.0.0/16
            address 10.0.0.0/8
            address 172.16.0.0/12
            address 192.168.0.0/16
            address ::1/128
            address fe80::/10
            address fc00::/7
        }
        server time1.vyos.net {
        }
        server time2.vyos.net {
        }
        server time3.vyos.net {
        }
    }
    ssh {
        port 22
    }
}
system {
    config-management {
        commit-revisions 100
    }
    console {
        device ttyS0 {
            kernel
            speed 115200
        }
    }
    host-name FW-HQ
    login {
        operator-group default {
            command-policy {
                allow "*"
            }
        }
        user vyos {
            authentication {
                encrypted-password ****************
                plaintext-password ****************
            }
        }
    }
    option {
        reboot-on-upgrade-failure 5
    }
    syslog {
        local {
            facility all {
                level info
            }
            facility local7 {
                level debug
            }
        }
        remote 10.10.20.10 {
            facility all {
                level warning
            }
            facility kern {
                level notice
            }
            port 514
            protocol udp
        }
    }
}
vpn {
    ipsec {
        authentication {
            psk BR-BKP {
                id 198.51.100.6
                secret CorpLab-IPsec-2026!
            }
            psk BR-PRI {
                id 198.51.100.2
                secret CorpLab-IPsec-2026!
            }
        }
        esp-group ESP-CORP {
            lifetime 3600
            mode tunnel
            pfs dh-group19
            proposal 10 {
                encryption aes256gcm128
                hash sha256
            }
        }
        ike-group IKEV2-CORP {
            dead-peer-detection {
                action restart
                interval 15
            }
            key-exchange ikev2
            lifetime 28800
            proposal 10 {
                dh-group 19
                encryption aes256gcm128
                hash sha256
            }
        }
        interface eth0
        interface eth2
        site-to-site {
            peer BR-BKP {
                authentication {
                    local-id 203.0.113.6
                    mode pre-shared-secret
                    remote-id 198.51.100.6
                }
                connection-type initiate
                default-esp-group ESP-CORP
                ike-group IKEV2-CORP
                local-address 203.0.113.6
                remote-address 198.51.100.6
                vti {
                    bind vti1
                    esp-group ESP-CORP
                }
            }
            peer BR-PRI {
                authentication {
                    local-id 203.0.113.2
                    mode pre-shared-secret
                    remote-id 198.51.100.2
                }
                connection-type initiate
                default-esp-group ESP-CORP
                ike-group IKEV2-CORP
                local-address 203.0.113.2
                remote-address 198.51.100.2
                vti {
                    bind vti0
                    esp-group ESP-CORP
                }
            }
        }
    }
}
