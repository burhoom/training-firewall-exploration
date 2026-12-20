# Reference solutions (instructors only - not deployed to the sandbox)

All router commands run inside the router container: `docksh seed-router` (root, no sudo).
Clean the router between tasks: `iptables -F; iptables -t nat -F PREROUTING; iptables -P INPUT ACCEPT; iptables -P OUTPUT ACCEPT; iptables -P FORWARD ACCEPT`
(or `docker restart seed-router`). Grade each task with `nc checker 7777` on the VM.

## Task 1.A
```
cd ~/Labsetup/Files/kernel_module && make && sudo insmod hello.ko     # checker: 1a
```

## Task 1.B
Replace `~/Labsetup/Files/packet_filter/seedFilter.c` with `seedFilter_task1b.c`, then
```
cd ~/Labsetup/Files/packet_filter && make && make ins                 # checker: 1b
sudo rmmod seedFilter                                                  # afterwards
```

## Task 2.A
```
iptables -A INPUT  -p icmp --icmp-type echo-request -j ACCEPT
iptables -A OUTPUT -p icmp --icmp-type echo-reply   -j ACCEPT
iptables -P OUTPUT DROP
iptables -P INPUT  DROP                                                # checker: 2a
```

## Task 2.B
```
iptables -A FORWARD -p icmp --icmp-type echo-request -s 192.168.60.0/24 -j ACCEPT
iptables -A FORWARD -p icmp --icmp-type echo-reply   -d 192.168.60.0/24 -j ACCEPT
iptables -P FORWARD DROP                                               # checker: 2b
```

## Task 2.C
```
iptables -A FORWARD -d 192.168.60.5 -p tcp --dport 23 -j ACCEPT
iptables -A FORWARD -s 192.168.60.5 -p tcp --sport 23 -j ACCEPT
iptables -P FORWARD DROP                                               # checker: 2c
```

## Task 3.A
Answer `432000` (`sysctl net.netfilter.nf_conntrack_tcp_timeout_established`). ICMP and unreplied UDP: 30 s.

## Task 3.B
```
iptables -A FORWARD -p tcp -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -p tcp -d 192.168.60.5 --dport 23 --syn -m conntrack --ctstate NEW -j ACCEPT
iptables -A FORWARD -p tcp -s 192.168.60.0/24 --syn -m conntrack --ctstate NEW -j ACCEPT
iptables -P FORWARD DROP                                               # checker: 3b
```

## Task 4 (FORWARD policy ACCEPT)
```
iptables -A FORWARD -s 10.9.0.5 -m limit --limit 10/minute --limit-burst 5 -j ACCEPT
iptables -A FORWARD -s 10.9.0.5 -j DROP                                # checker: 4
```

## Task 5 - nth
```
iptables -t nat -A PREROUTING -p udp --dport 8080 -m statistic --mode nth --every 3 --packet 0 -j DNAT --to-destination 192.168.60.5:8080
iptables -t nat -A PREROUTING -p udp --dport 8080 -m statistic --mode nth --every 2 --packet 0 -j DNAT --to-destination 192.168.60.6:8080
iptables -t nat -A PREROUTING -p udp --dport 8080 -j DNAT --to-destination 192.168.60.7:8080   # checker: 5a
```

## Task 5 - random
```
iptables -t nat -F PREROUTING
iptables -t nat -A PREROUTING -p udp --dport 8080 -m statistic --mode random --probability 0.3333 -j DNAT --to-destination 192.168.60.5:8080
iptables -t nat -A PREROUTING -p udp --dport 8080 -m statistic --mode random --probability 0.5 -j DNAT --to-destination 192.168.60.6:8080
iptables -t nat -A PREROUTING -p udp --dport 8080 -j DNAT --to-destination 192.168.60.7:8080   # checker: 5b
```
