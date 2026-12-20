# Firewall Exploration Lab (SEED Labs) - CyberRangeCZ CTF

The SEED Labs **Firewall Exploration Lab** (Ubuntu 20.04, container version) packaged as a
CyberRangeCZ Platform training with **per-student flags**.

## Topology

| Node | Image / flavor | Network | IP | Student access |
|---|---|---|---|---|
| `seed-vm` | `seed` / m1.medium (mgmt user `ubuntu`) | `lab-net` 10.1.26.0/24 (user accessible) | 10.1.26.23 | `user` / `Password123`, sudo + docker |
| `checker` | `debian-12-x86_64` / m1.small (mgmt user `debian`) | `checker-net` 10.1.27.0/24 (not accessible) | 10.1.27.10 | none |
| `router` | `debian-12-x86_64` / m1.small | both + WAN | .1 | none |

`seed-vm` runs the **official, unmodified Labsetup** (`~/Labsetup/docker-compose.yml`):

| Container | Address |
|---|---|
| `hostA-10.9.0.5` | 10.9.0.5 (outside) |
| `seed-router` | 10.9.0.11 / 192.168.60.11 |
| `host1-192.168.60.5`, `host2-192.168.60.6`, `host3-192.168.60.7` | internal |
| the VM itself | 10.9.0.1 |

`checker` holds the flags (root only) and serves a grading menu on TCP 7777. Students run
`nc checker 7777` on the VM; the checker logs in to the VM over SSH (account `labcheck`), inspects
the VM and containers and runs live network tests between the containers, then prints the flag.

## Levels (100 points)

| # | Level | Points | Answer |
|---|---|---|---|
| 1 | Task 1.A - hello kernel module | 5 | `flag_task1a` |
| 2 | Task 1.B - Netfilter LKM blocks ping + telnet to the VM | 20 | `flag_task1b` |
| 3 | Task 2.A - protecting the router | 8 | `flag_task2a` |
| 4 | Task 2.B - protecting the internal network (ICMP) | 12 | `flag_task2b` |
| 5 | Task 2.C - protecting internal servers (stateless) | 15 | `flag_task2c` |
| 6 | Task 3.A - connection tracking (question) | 5 | static `432000` |
| 7 | Task 3.B - stateful firewall | 15 | `flag_task3b` |
| 8 | Task 4 - limiting traffic | 8 | `flag_task4` |
| 9 | Task 5 - load balancing, nth | 6 | `flag_task5a` |
| 10 | Task 5 - load balancing, random | 6 | `flag_task5b` |

Grade /20 = score / 5.

## Repository layout

```
topology.yml            VMs, networks, IPs
variables.yml           APG per-student flags (9 x password, length 16)
training.json           training definition (import in the Trainings UI)
provisioning/
  playbook.yml          seed-vm -> checker -> checker-access -> logging
  requirements.yml      community roles (user-access, chrony, sandbox-logging)
  host_vars/seed-vm.yml
  roles/common          /etc/hosts names (seed-vm, checker)
  roles/seedvm          packages, Labsetup, docker-compose build/up, labcheck account, baseline facts
  roles/checker         flags, SSH key, checker.py service (TCP 7777)
  roles/checker-access  authorizes the checker key on seed-vm
solutions/              instructor-only reference solutions (not deployed)
DEPLOYMENT.md           how to deploy + checklist + known limitations
game_design.md          design notes per level
```

See **DEPLOYMENT.md** before the first deployment.

Licence: lab content (c) Wenliang Du, CC BY-NC-SA 4.0 - see ATTRIBUTION.txt.
