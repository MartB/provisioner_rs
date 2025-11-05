# The IP needs to be assigned first

This should later be done automatically:
`ifconfig wlp6s0f3u3u3 192.168.42.1 netmask 255.255.255.0 broadcast 192.168.42.255`
or
```
sudo ip addr add 192.168.42.1/24 broadcast 192.168.42.255 dev wlp6s0f3u3u3
```

It doesnt start when there is no wifi, ideally it should skip the DNS and DHCP server start but still start the web-server.
If there is no wifi interface, the wifi selection should also not be possible.



23:26:36.385521 IP (tos 0x0, ttl 64, id 31600, offset 0, flags [DF], proto UDP (17), length 328)
    martb-laptop.bootps > 192.168.42.255.bootpc: [bad udp cksum 0xd796 -> 0x2c79!] BOOTP/DHCP, Reply, length 300, xid 0xecda288, Flags [none] (0x0000)
	  Your-IP 192.168.42.2
	  Client-Ethernet-Address da:02:e0:34:41:f5 (oui Unknown)
	  Vendor-rfc1048 Extensions
	    Magic Cookie 0x63825363
	    DHCP-Message (53), length 1: ACK
	    Server-ID (54), length 4: martb-laptop
	    Lease-Time (51), length 4: 7200
	    Subnet-Mask (1), length 4: 255.255.255.0
	    Default-Gateway (3), length 4: martb-laptop
	    Domain-Name-Server (6), length 8: martb-laptop,martb-laptop
	    URL (114), length 20: "http://192.168.42.1/"
	    END (255), length 0
