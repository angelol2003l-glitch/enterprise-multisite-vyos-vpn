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
        name BR-USERS-TO-VPN {
            default-action drop
            default-log
            rule 10 {
                action accept
                destination {
                    address 10.10.20.10
                    port 8080,5432
                }
                protocol tcp
            }
            rule 20 {
                action accept
                destination {
                    address 10.10.30.10
                    port 80,443
                }
                protocol tcp
            }
            rule 30 {
                action accept
                destination {
                    address 10.10.20.0/24
                }
                protocol icmp
            }
            rule 31 {
                action accept
                destination {
                    address 10.10.30.0/24
                }
                protocol icmp
            }
        }
        name LAN-TO-WAN {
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
        name LOCAL-TO-VPN {
            default-action drop
            default-log
            rule 10 {
                action accept
                protocol ospf
            }
            rule 20 {
                action accept
                destination {
                    port 3784,4784
                }
                protocol udp
            }
            rule 30 {
                action accept
                description "Allow Syslog to HQ-SRV"
                destination {
                    address 10.10.20.10
                    port 514
                }
                protocol udp
            }
            rule 40 {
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
        name VPN-TO-LOCAL {
            default-action drop
            default-log
            rule 10 {
                action accept
                protocol ospf
            }
            rule 20 {
                action accept
                destination {
                    port 3784,4784
                }
                protocol udp
            }
            rule 30 {
                action accept
                description "Allow SSH only from HQ-MGMT"
                destination {
                    port 22
                }
                protocol tcp
                source {
                    address 10.10.99.0/24
                }
            }
            rule 40 {
                action accept
                protocol icmp
            }
        }
        name WAN-TO-LOCAL {
            default-action drop
            default-log
            rule 10 {
                action accept
                destination {
                    port 500,4500
                }
                protocol udp
                source {
                    address 203.0.113.2
                }
            }
            rule 11 {
                action accept
                destination {
                    port 500,4500
                }
                protocol udp
                source {
                    address 203.0.113.6
                }
            }
            rule 20 {
                action accept
                protocol esp
                source {
                    address 203.0.113.2
                }
            }
            rule 21 {
                action accept
                protocol esp
                source {
                    address 203.0.113.6
                }
            }
            rule 30 {
                action accept
                protocol icmp
                source {
                    address 198.51.100.1
                }
            }
            rule 31 {
                action accept
                protocol icmp
                source {
                    address 198.51.100.5
                }
            }
        }
    }
    zone GUEST {
        default-action drop
        default-log
        member {
            interface eth1.50
        }
    }
    zone LOCAL {
        default-action drop
        default-log
        from VPN {
            firewall {
                name VPN-TO-LOCAL
            }
        }
        from WAN {
            firewall {
                name WAN-TO-LOCAL
            }
        }
        local-zone
    }
    zone USERS {
        default-action drop
        default-log
        member {
            interface eth1.40
        }
    }
    zone VPN {
        default-action drop
        default-log
        from LOCAL {
            firewall {
                name LOCAL-TO-VPN
            }
        }
        from USERS {
            firewall {
                name BR-USERS-TO-VPN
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
        from GUEST {
            firewall {
                name LAN-TO-WAN
            }
        }
        from LOCAL {
            firewall {
                name LOCAL-TO-WAN
            }
        }
        from USERS {
            firewall {
                name LAN-TO-WAN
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
        address 198.51.100.2/30
        description WAN-PRIMARY-ISP
        offload {
            gro
            gso
            sg
            tso
        }
    }
    ethernet eth1 {
        description LAN-802.1Q-TRUNK-SW-BRANCH
        vif 40 {
            address 10.20.40.1/24
            description VLAN40-BRANCH-USERS
        }
        vif 50 {
            address 10.20.50.1/24
            description VLAN50-GUEST-ISOLATED
        }
    }
    ethernet eth2 {
        address 198.51.100.6/30
        description WAN-BACKUP-ISP
    }
    ethernet eth3 {
    }
    loopback lo {
        address 10.255.0.2/32
    }
    vti vti0 {
        address 172.31.255.2/30
        description IPsec-VTI-PRIMARY
        ip {
            adjust-mss 1360
        }
        mtu 1436
    }
    vti vti1 {
        address 172.31.255.6/30
        description IPsec-VTI-BACKUP
        ip {
            adjust-mss 1360
        }
        mtu 1436
    }
}
nat {
    source {
        rule 100 {
            description SNAT-BR-WAN-PRIMARY
            outbound-interface {
                name eth0
            }
            source {
                address 10.20.0.0/16
            }
            translation {
                address masquerade
            }
        }
        rule 110 {
            description SNAT-BR-WAN-BACKUP
            outbound-interface {
                name eth2
            }
            source {
                address 10.20.0.0/16
            }
            translation {
                address masquerade
            }
        }
    }
}
protocols {
    bfd {
        peer 172.31.255.1 {
            interval {
                multiplier 3
                receive 300
                transmit 300
            }
        }
        peer 172.31.255.5 {
            interval {
                multiplier 3
                receive 300
                transmit 300
            }
        }
    }
    ospf {
        interface eth1.40 {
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
            router-id 10.255.0.2
        }
        passive-interface default
    }
    static {
        route 0.0.0.0/0 {
            next-hop 198.51.100.1 {
                distance 10
            }
            next-hop 198.51.100.5 {
                distance 20
            }
        }
        route 203.0.113.2/32 {
            next-hop 198.51.100.1 {
                distance 1
            }
        }
        route 203.0.113.6/32 {
            next-hop 198.51.100.5 {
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
    host-name FW-BRANCH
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
            source-address 172.31.255.2
        }
    }
}
vpn {
    ipsec {
        authentication {
            psk HQ-BKP {
                id 203.0.113.6
                secret CorpLab-IPsec-2026!
            }
            psk HQ-PRI {
                id 203.0.113.2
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
            peer HQ-BKP {
                authentication {
                    local-id 198.51.100.6
                    mode pre-shared-secret
                    remote-id 203.0.113.6
                }
                connection-type initiate
                default-esp-group ESP-CORP
                ike-group IKEV2-CORP
                local-address 198.51.100.6
                remote-address 203.0.113.6
                vti {
                    bind vti1
                    esp-group ESP-CORP
                }
            }
            peer HQ-PRI {
                authentication {
                    local-id 198.51.100.2
                    mode pre-shared-secret
                    remote-id 203.0.113.2
                }
                connection-type initiate
                default-esp-group ESP-CORP
                ike-group IKEV2-CORP
                local-address 198.51.100.2
                remote-address 203.0.113.2
                vti {
                    bind vti0
                    esp-group ESP-CORP
                }
            }
        }
    }
}
