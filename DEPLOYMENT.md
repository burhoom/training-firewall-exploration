# Deployment guide

## 1. Before importing

| Check | Why |
|---|---|
| `openstack image show seed` and `openstack image show debian-12-x86_64` | Wrong image names fail the build immediately. |
| `openstack flavor show m1.medium` / `m1.small` | Same for flavors. |
| `mgmt_user` of the `seed` image is `ubuntu` (as in your buffer-overflow lab) | Must be an existing sudo account in the image. |
| The `seed` image is SEED **Ubuntu 20.04** with `docker` and `docker-compose` | The seedvm role stops with an error if either is missing. |
| The sandbox has Internet access through the router/WAN | Provisioning pulls `handsonsecurity/seed-ubuntu:large` from Docker Hub and runs `apt-get`. |
| Kernel headers: `/lib/modules/$(uname -r)/build` exists in the image (or the matching `linux-headers-*` package is installable) | Needed for Task 1. The build prints a WARNING (not an error) if missing. |
| VMs boot without Secure Boot / module signature enforcement | Otherwise `insmod` of unsigned modules is refused. |

Docker Hub limits anonymous pulls (about 100 per 6 h per public IP). One sandbox = one pull of
`seed-ubuntu:large`. For 30+ sandboxes behind one NAT address, build the pool in batches, use a
registry mirror, or bake the image into the `seed` VM image (`docker pull handsonsecurity/seed-ubuntu:large`).

## 2. Platform steps

1. **Sandbox definition**: push this repository to your git server and import it
   (topology.yml + variables.yml at the root, provisioning/ folder).
2. **Pool**: create a pool from it and tick **"Generate variant sandboxes"** (per-student flags).
3. **Training**: import `training.json` in the Training definitions UI.
4. **Instance**: create a training instance with that pool.

## 3. Smoke test one sandbox (instructor)

On `seed-vm` (as `user`):

```
dockps                         # 5 containers running
nc checker 7777                # menu appears; choose 1a -> FAIL (hello not loaded) = checker works
```

Then follow `solutions/SOLUTIONS.md` once end to end; every option must print a flag that the
training level accepts.

## 4. How grading works and its limits

* Flags exist **only on the checker** (`/opt/checker/flags`, root 0600). The student has no account there.
* The checker uses SSH key auth to `labcheck@seed-vm` (NOPASSWD sudo), then `docker exec` into the containers.
* Every graded check is **behavioural** (real pings / TCP connections / UDP datagrams between the containers),
  plus a few rule inspections (e.g. "no conntrack in Task 2.C", "FORWARD policy DROP in Task 3.B").
* Residual risk: the student is root on `seed-vm`, so a determined student could tamper with the tools the
  checker calls (e.g. replace `docker` with a fake). That takes deliberate effort and leaves traces in the
  command logs (sandbox-logging). Flags can never be read directly.
* Checks take a global lock (one at a time per sandbox); load-balancing checks take ~25 s.

## 5. Troubleshooting

| Symptom | Fix |
|---|---|
| `Temporary failure resolving 'archive.ubuntu.com'` while building the router | Docker's bridge network has no working DNS in this cloud. Fixed: the router image is now built with `--network host` (the VM's own DNS), with retries and a fallback to the base image. |
| Build fails at "Check that all lab containers are running" | The task prints `docker logs` of the failing container; usually a Docker Hub pull problem. |
| Checker: "checker can reach the SEED VM over SSH" FAIL | Student blocked tcp/22 on the VM or broke the `labcheck` account; restore or rebuild the sandbox. |
| Checker: containers not running | On the VM: `cd ~/Labsetup && dcup -d` (also started at boot by `seed-labsetup.service`). |
| Task 1 `make` fails: no `/lib/modules/.../build` | Install headers for the running kernel, or fix the image. |
| VM frozen after `insmod` | Kernel bug in the student's module: reboot the VM from the platform; containers come back at boot. |
| Task 4 shows 0 replies | The limit token bucket was empty: wait 1 minute and re-check. |
| Task 5: "Port 8080/udp is busy" | Student's own `nc -luk 8080` still running; the checker kills `nc -lu*` itself, otherwise restart the host container. |
