# Game design notes

**Source**: SEED Labs Firewall Exploration Lab (Ubuntu 20.04 version) and its official Labsetup
(docker-compose: hostA, router, host1-3). The lab is kept as close to the handout as possible:
same containers, same addresses, same commands. What changes is only *how success is proven*.

## Architecture choice

* One **SEED VM** runs the official containers, exactly as students would at home. Netfilter hooks
  registered with `init_net` and iptables rules inside the router container behave as in the handout.
* Because the student must be root on that VM (insmod, docker), flags cannot live there. A hidden
  **checker** VM holds them and grades by observing behaviour. It is on a non-user-accessible network.
* Sandbox networks (10.1.26.0/24, 10.1.27.0/24) do not overlap the lab's docker networks.

## Levels

| Level | What the flag proves | Checks |
|---|---|---|
| 1.A | An LKM was built and loaded | `hello` in /proc/modules |
| 1.B | Packet filter in the kernel, not iptables | VM INPUT/OUTPUT empty (vs. baseline), new out-of-tree module loaded, hostA cannot ping/telnet 10.9.0.1, hostA can still reach VM:22 |
| 2.A | Handout rules applied on the router | INPUT/OUTPUT policies DROP, ping router OK, telnet router blocked |
| 2.B | ICMP policy on FORWARD | 4 handout restrictions tested with ping and telnet from both sides |
| 2.C | Stateless server protection | no conntrack in rules; .5:23 reachable, .6/.7:23 not; temporary server on .5:9090 unreachable from outside, reachable from host2; host1 cannot reach outside |
| 3.A | Understanding of conntrack timeouts | static answer 432000 (TCP established) |
| 3.B | Stateful rewrite of 2.C + internal->external allowed | `--ctstate` used, FORWARD policy DROP, same tests but host1 -> 10.9.0.5:23 must work |
| 4 | Rate limiting needs the DROP rule | both rules present; 20 fast pings -> 1..14 replies |
| 5 nth | Correct round-robin with nth | 30 datagrams (unique source ports) -> 10/10/10 (+/-1) |
| 5 random | Correct conditional probabilities | 60 datagrams -> each >= 8 (~20 expected) |

Observation-only items of the handout (1.B items 1-2, 2.A questions, 3.A ICMP/UDP, 3.B comparison,
4 explanation, 5 explanations) are left to the written report, as in the original lab.

## Scoring

100 points; hint penalties 2-6 points; solution = 0 for the level. Grade /20 = score / 5.

## Tested

The checker was run end-to-end against a network-namespace replica of the Labsetup topology with the
reference solutions (every task PASS) and with typical mistakes (e.g. `--every 3` three times in Task 5,
missing DROP rule in Task 4, conntrack in 2.C - all FAIL as intended). The kernel modules (hello.c,
seedFilter.c, solutions/seedFilter_task1b.c) compile cleanly against Ubuntu 20.04 kernel headers 5.4 and 5.15.0-139 (the kernel of the deployed `seed` image).
Not testable outside the platform: the Ansible run itself, APG, Docker Hub pulls on the cloud.
