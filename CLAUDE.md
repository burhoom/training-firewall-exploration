# CLAUDE.md - context for this repository

CyberRangeCZ training: SEED Labs Firewall Exploration Lab (Ubuntu 20.04, container version) as a CTF.
Same conventions as the buffer-overflow lab (see platform docs https://docs.platform.cyberrange.cz/).

* Two artifacts: sandbox definition (topology.yml, variables.yml, provisioning/) and training.json,
  linked only by the APG variable names `flag_task1a ... flag_task5b` (`answer_variable_name`).
  `variant_sandboxes: true`; tick "Generate variant sandboxes" when creating the pool.
* seed-vm (image `seed`, mgmt_user `ubuntu`) runs the unmodified official Labsetup via docker-compose.
  Student: user/Password123, sudo, docker group, SEED aliases (dcup, dockps, docksh) in ~/.bashrc.
* checker (debian-12, hidden network) stores the flags root-only and serves `nc checker 7777`.
  It SSHes to labcheck@seed-vm (key generated on checker, authorized by role checker-access),
  runs `sudo docker exec -i <container> bash -s` with the test script on stdin.
* Flags are planted from the APG variables (`{{ flag_* }}`), never self-generated.
* Play order matters: seed-vm (sets baseline facts) -> checker (reads hostvars['seed-vm'], publishes
  checker_pubkey) -> checker-access.
* Sandbox CIDRs (10.1.26.0/24, 10.1.27.0/24) must not overlap 10.9.0.0/24 or 192.168.60.0/24.
* Container names are fixed by docker-compose.yml: hostA-10.9.0.5, seed-router,
  host1-192.168.60.5, host2-192.168.60.6, host3-192.168.60.7. checker.py depends on them.
* Regenerate nothing by hand in training.json: edit levels carefully, keep 100 points total.
* GOTCHA (seen on the real platform): containers on the docker bridge could not resolve DNS
  (`Temporary failure resolving 'archive.ubuntu.com'`) while the VM could. Never rely on
  `docker-compose build`: the role builds `seed-router-image` itself with `docker build --network host`
  (retries, then falls back to tagging the base image), preloads the netfilter modules on the VM,
  and `docker-compose up -d` reuses the image.
* The deployed `seed` image runs kernel 5.15.0-139 (HWE); the LKM code is tested against 5.4 and 5.15 headers.
