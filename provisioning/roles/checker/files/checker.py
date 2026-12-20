#!/usr/bin/env python3
"""Firewall Exploration Lab - hidden grading service (TCP 7777, host "checker").

Students connect from the SEED VM with:   nc checker 7777
For each task the checker logs in to the SEED VM over SSH (account "labcheck"),
inspects the VM / the lab containers (docker exec) and runs live network tests
between the containers. If every check passes it prints the task's flag.
Flags are stored root-only on this host; students have no account here.
"""
import ipaddress
import json
import os
import re
import socket
import socketserver
import subprocess
import threading
import time

PORT = int(os.environ.get("CHK_PORT", "7777"))
VM = os.environ.get("CHK_VM", "10.1.26.23")
VM_USER = os.environ.get("CHK_VM_USER", "labcheck")
BASE = os.environ.get("CHK_BASE", "/opt/checker")
KEY = os.path.join(BASE, "id_ed25519")
FLAGS = os.path.join(BASE, "flags")
BASELINE = os.path.join(BASE, "baseline.json")
SSH = os.environ.get("CHK_SSH", "ssh")
ALLOWED = [ipaddress.ip_network(n) for n in
           os.environ.get("CHK_ALLOWED", "10.1.26.0/24,127.0.0.0/8").split(",")]

HOSTA = "hostA-10.9.0.5"
HOST1 = "host1-192.168.60.5"
HOST2 = "host2-192.168.60.6"
HOST3 = "host3-192.168.60.7"
ROUTER = "seed-router"
CONTAINERS = [HOSTA, HOST1, HOST2, HOST3, ROUTER]
INTERNAL = {HOST1: "192.168.60.5", HOST2: "192.168.60.6", HOST3: "192.168.60.7"}

LOCK = threading.Lock()   # one check at a time: tests share the same containers


# =========================================================== remote execution
def _ssh(remote_cmd, script, timeout):
    argv = [SSH, "-i", KEY,
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/chk-%r@%h",
            "-o", "ControlPersist=120",
            "%s@%s" % (VM_USER, VM), remote_cmd]
    try:
        r = subprocess.run(argv, input=script.encode(), stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return False, ""
    if r.returncode == 255:
        return False, ""
    return True, r.stdout.decode("utf-8", "replace")


def vm(script, timeout=60):
    """Run a bash script as root on the SEED VM. Returns (ok, stdout)."""
    return _ssh("sudo -n bash -s", script, timeout)


def ct(container, script, timeout=60):
    """Run a bash script as root inside a lab container. Returns (ok, stdout)."""
    return _ssh("sudo -n docker exec -i %s bash -s" % container, script, timeout)


def yes(out):
    return out.strip().endswith("YES")


def ping_ok(container, ip):
    ok, out = ct(container, "ping -n -c 2 -W 1 %s >/dev/null 2>&1 && echo YES || echo NO\n" % ip)
    return ok and yes(out)


def tcp_ok(container, ip, port):
    ok, out = ct(container, 'timeout 3 bash -c "exec 3<>/dev/tcp/%s/%d" 2>/dev/null '
                            '&& echo YES || echo NO\n' % (ip, port))
    return ok and yes(out)


def ct_listening(container, port):
    ok, out = ct(container, "ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq '[:.]%d$' "
                            "&& echo YES || echo NO\n" % port)
    return ok and yes(out)


def vm_listening(port):
    ok, out = vm("ss -ltnH | awk '{print $4}' | grep -Eq '[:.]%d$' && echo YES || echo NO\n" % port)
    return ok and yes(out)


def router_rules(table="filter"):
    ok, out = ct(ROUTER, "iptables -t %s -S\n" % table)
    return out if ok else ""


def start_tcp_server(container, port, seconds=60):
    """Start a throw-away TCP server (python http.server) inside a container."""
    vm("docker exec %s pkill -f 'http.server %d' >/dev/null 2>&1\n"
       "docker exec -d %s timeout %d python3 -m http.server %d\n" % (container, port, container, seconds, port))
    for _ in range(10):
        if ct_listening(container, port):
            return True
        time.sleep(0.5)
    return False


def stop_tcp_server(container, port):
    vm("docker exec %s pkill -f 'http.server %d' >/dev/null 2>&1; true\n" % (container, port))


def read_flag(name):
    with open(os.path.join(FLAGS, name)) as f:
        return f.read().strip()


def load_baseline():
    try:
        with open(BASELINE) as f:
            data = json.load(f)
        return [l.strip() for l in data.get("ipt", [])], list(data.get("oot", []))
    except (OSError, ValueError):
        return [], []


# =================================================================== report
class Report:
    def __init__(self, out):
        self.out = out
        self.ok = True

    def line(self, text=""):
        self.out(text + "\n")

    def check(self, cond, text, why=""):
        if cond:
            self.line("  [PASS] " + text)
        else:
            self.ok = False
            self.line("  [FAIL] " + text)
            if why:
                self.line("         -> " + why)
        return cond


def preflight(rep, need_containers=True):
    ok, _ = vm("true\n")
    if not rep.check(ok, "checker can reach the SEED VM over SSH",
                     "Do not block SSH (tcp/22) on the VM and do not touch the 'labcheck' account."):
        return False
    if need_containers:
        ok, out = vm("docker ps --format '{{.Names}}'\n")
        running = set(out.split()) if ok else set()
        missing = [c for c in CONTAINERS if c not in running]
        if not rep.check(not missing, "all lab containers are running",
                         "Not running: %s. Start them: cd ~/Labsetup && dcup -d" % ", ".join(missing)):
            return False
    return True


def finish(rep, flag_name, label):
    if rep.ok:
        rep.line("\nResult: ALL CHECKS PASSED")
        rep.line("Flag for %s: %s\n" % (label, read_flag(flag_name)))
    else:
        rep.line("\nResult: FAILED - fix the problems above and run the check again.\n")


# =================================================================== tasks
def task1a(out):
    rep = Report(out)
    rep.line("\nTask 1.A - simple kernel module")
    if preflight(rep, need_containers=False):
        ok, o = vm("grep -qE '^hello ' /proc/modules && echo YES || echo NO\n")
        rep.check(ok and yes(o), "module 'hello' is loaded in the VM kernel",
                  "Build it in ~/Labsetup/Files/kernel_module (make) and load it: sudo insmod hello.ko")
    finish(rep, "task1a", "Task 1.A")


def task1b(out):
    rep = Report(out)
    rep.line("\nTask 1.B - firewall implemented with Netfilter (protect the VM 10.9.0.1)")
    if not preflight(rep):
        finish(rep, "task1b", "Task 1.B")
        return
    base_ipt, base_oot = load_baseline()
    ok, o = vm("iptables -S INPUT; iptables -S OUTPUT\n")
    extra = [l.strip() for l in o.splitlines() if l.strip() and l.strip() not in base_ipt] if ok else ["?"]
    rep.check(not extra, "no iptables rules in the VM's INPUT/OUTPUT chains (the LKM must do the job)",
              "Remove them (sudo iptables -F; sudo iptables -P INPUT ACCEPT; sudo iptables -P OUTPUT ACCEPT). "
              "Found: " + "; ".join(extra)[:250])
    ok, mods = vm("cat /proc/modules\n")
    new = []
    for l in (mods.splitlines() if ok else []):
        p = l.split()
        if p and re.match(r"^\(.*O.*\)$", p[-1]) and p[0] not in base_oot and p[0] != "hello":
            new.append(p[0])
    rep.check(bool(new), "your packet-filter module is loaded%s" % (" (" + ", ".join(new) + ")" if new else ""),
              "Load it: cd ~/Labsetup/Files/packet_filter && make && sudo insmod seedFilter.ko")
    if rep.check(vm_listening(23), "the VM's telnet server is listening on tcp/23",
                 "Keep it running (sudo systemctl start openbsd-inetd) - block it with your module instead."):
        rep.check(not tcp_ok(HOSTA, "10.9.0.1", 23), "hostA (10.9.0.5) cannot telnet to the VM (10.9.0.1)",
                  "A TCP connection from hostA to 10.9.0.1:23 still succeeds.")
    rep.check(not ping_ok(HOSTA, "10.9.0.1"), "hostA cannot ping the VM (10.9.0.1)",
              "hostA still receives ICMP echo replies from 10.9.0.1.")
    rep.check(tcp_ok(HOSTA, "10.9.0.1", 22), "not too broad: hostA can still reach the VM's SSH server (tcp/22)",
              "Your module blocks more than ping and telnet.")
    finish(rep, "task1b", "Task 1.B")


def task2a(out):
    rep = Report(out)
    rep.line("\nTask 2.A - protecting the router")
    if preflight(rep):
        rules = router_rules()
        rep.check("-P INPUT DROP" in rules and "-P OUTPUT DROP" in rules,
                  "router: default policy DROP on INPUT and OUTPUT",
                  "Run the four iptables commands of Task 2.A inside the router container.")
        if rep.check(ct_listening(ROUTER, 23), "router's telnet server is listening on tcp/23",
                     "Restart the router container (docker restart seed-router) and set the rules again."):
            rep.check(not tcp_ok(HOSTA, "10.9.0.11", 23), "hostA cannot telnet to the router (10.9.0.11)",
                      "A TCP connection from hostA to 10.9.0.11:23 still succeeds.")
        rep.check(ping_ok(HOSTA, "10.9.0.11"), "hostA can still ping the router (10.9.0.11)",
                  "Echo requests/replies must be accepted.")
    finish(rep, "task2a", "Task 2.A")


def task2b(out):
    rep = Report(out)
    rep.line("\nTask 2.B - protecting the internal network (ICMP)")
    if preflight(rep):
        rep.check(not ping_ok(HOSTA, "192.168.60.5"), "1. outside hosts cannot ping internal hosts (hostA -> 192.168.60.5)",
                  "hostA still gets replies from 192.168.60.5.")
        rep.check(ping_ok(HOSTA, "10.9.0.11"), "2. outside hosts can ping the router (hostA -> 10.9.0.11)",
                  "Did you clean up Task 2.A (iptables -F; -P INPUT ACCEPT; -P OUTPUT ACCEPT)?")
        rep.check(ping_ok(HOST1, "10.9.0.5"), "3. internal hosts can ping outside hosts (host1 -> 10.9.0.5)",
                  "Echo requests going out AND echo replies coming back must both pass the FORWARD chain.")
        pre = ct_listening(HOST1, 23) and ct_listening(HOSTA, 23)
        if rep.check(pre, "telnet servers are running on hostA and host1",
                     "Restart the containers: cd ~/Labsetup && dcdown && dcup -d"):
            rep.check(not tcp_ok(HOSTA, "192.168.60.5", 23), "4. other traffic is blocked: hostA -> 192.168.60.5:23",
                      "TCP from outside to inside still passes the router.")
            rep.check(not tcp_ok(HOST1, "10.9.0.5", 23), "4. other traffic is blocked: host1 -> 10.9.0.5:23",
                      "TCP from inside to outside still passes the router.")
    finish(rep, "task2b", "Task 2.B")


def server_checks(rep, internal_to_external_allowed):
    """Common behaviour tests for Tasks 2.C and 3.B."""
    pre = all(ct_listening(c, 23) for c in (HOSTA, HOST1, HOST2, HOST3))
    if not rep.check(pre, "telnet servers are running on all hosts",
                     "Restart the containers: cd ~/Labsetup && dcdown && dcup -d"):
        return
    rep.check(tcp_ok(HOSTA, "192.168.60.5", 23), "1. outside can telnet to 192.168.60.5",
              "hostA cannot open tcp/23 on 192.168.60.5.")
    rep.check(not tcp_ok(HOSTA, "192.168.60.6", 23) and not tcp_ok(HOSTA, "192.168.60.7", 23),
              "1. outside cannot telnet to 192.168.60.6 / 192.168.60.7",
              "hostA can still open tcp/23 on .6 or .7.")
    if rep.check(start_tcp_server(HOST1, 9090), "test server started on 192.168.60.5:9090", "internal error"):
        rep.check(not tcp_ok(HOSTA, "192.168.60.5", 9090), "2. outside cannot reach other internal servers (hostA -> .5:9090)",
                  "hostA can open tcp/9090 on 192.168.60.5.")
        rep.check(tcp_ok(HOST2, "192.168.60.5", 9090), "3. internal hosts can reach internal servers (host2 -> .5:9090)",
                  "host2 cannot reach 192.168.60.5:9090.")
        stop_tcp_server(HOST1, 9090)
    if internal_to_external_allowed:
        rep.check(tcp_ok(HOST1, "10.9.0.5", 23), "internal hosts can visit external servers (host1 -> 10.9.0.5:23)",
                  "host1 cannot open tcp/23 on 10.9.0.5.")
    else:
        rep.check(not tcp_ok(HOST1, "10.9.0.5", 23), "4. internal hosts cannot reach external servers (host1 -> 10.9.0.5:23)",
                  "host1 can still open tcp/23 on 10.9.0.5.")


def task2c(out):
    rep = Report(out)
    rep.line("\nTask 2.C - protecting internal servers (stateless)")
    if preflight(rep):
        rules = router_rules()
        rep.check(not re.search(r"conntrack|--ctstate|--state", rules),
                  "5. no connection tracking in the router's rules",
                  "Task 2.C must be solved without -m conntrack / -m state.")
        server_checks(rep, internal_to_external_allowed=False)
    finish(rep, "task2c", "Task 2.C")


def task3b(out):
    rep = Report(out)
    rep.line("\nTask 3.B - stateful firewall")
    if preflight(rep):
        rules = router_rules()
        rep.check("--ctstate" in rules or "--state" in rules, "the router's rules use connection tracking",
                  "Use -m conntrack --ctstate ESTABLISHED,RELATED / NEW.")
        rep.check("-P FORWARD DROP" in rules, "FORWARD default policy is DROP",
                  "iptables -P FORWARD DROP")
        server_checks(rep, internal_to_external_allowed=True)
    finish(rep, "task3b", "Task 3.B")


def task4(out):
    rep = Report(out)
    rep.line("\nTask 4 - limiting network traffic")
    if preflight(rep):
        fwd = [l for l in router_rules().splitlines() if l.startswith("-A FORWARD")]
        rep.check(any("10.9.0.5" in l and "-m limit" in l and "ACCEPT" in l for l in fwd),
                  "router: limit rule for 10.9.0.5 in FORWARD", "Add the first rule of Task 4.")
        rep.check(any("10.9.0.5" in l and "-j DROP" in l and "limit" not in l for l in fwd),
                  "router: DROP rule for 10.9.0.5 in FORWARD", "Add the second rule of Task 4.")
        ok, o = ct(HOSTA, "ping -n -c 20 -i 0.3 -W 1 192.168.60.5 | grep -o '[0-9]* received'\n", timeout=40)
        m = re.search(r"(\d+) received", o) if ok else None
        got = int(m.group(1)) if m else -1
        rep.check(1 <= got <= 14, "20 fast pings hostA -> 192.168.60.5: %s replies (limited, not zero)" %
                  (got if got >= 0 else "?"),
                  "Expected only a burst of ~5 + ~10/minute to pass. If you got 0, wait one minute "
                  "(the token bucket refills) and retry; if you got 20, the traffic is not limited.")
    finish(rep, "task4", "Task 4")


LBSRV = r'''
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.bind(("0.0.0.0", 8080))
except OSError:
    open("/tmp/lbcount", "w").write("ERR\n"); raise SystemExit
s.settimeout(0.5)
n, end = 0, time.time() + %d
while time.time() < end:
    try:
        s.recvfrom(2048); n += 1
    except socket.timeout:
        pass
open("/tmp/lbcount", "w").write("%%d\n" %% n)
'''


def lb_experiment(rep, packets, seconds=14):
    """Send `packets` UDP datagrams (each from a new socket) hostA -> 10.9.0.11:8080
    and count how many reach each internal host. Returns {container: count} or None."""
    for c in INTERNAL:
        ct(c, "pkill -f 'nc -.*u' >/dev/null 2>&1; pkill -f lbsrv.py >/dev/null 2>&1; rm -f /tmp/lbcount\n"
              "cat > /tmp/lbsrv.py <<'EOF'\n" + (LBSRV % seconds) + "EOF\n")
        vm("docker exec -d %s python3 /tmp/lbsrv.py\n" % c)
    time.sleep(1.5)
    # Every datagram uses its own, never-reused source port, so that each one is a
    # NEW conntrack entry and goes through the nat/PREROUTING rules.
    ct(HOSTA, "python3 - <<'EOF'\nimport random, socket, time\n"
              "base = random.randint(20000, 60000 - %d)\n"
              "for i in range(%d):\n"
              "    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
              "    s.bind(('', base + i))\n"
              "    s.sendto(b'hello %%d\\n' %% i, ('10.9.0.11', 8080)); s.close(); time.sleep(0.03)\n"
              "EOF\n" % (packets, packets), timeout=60)
    time.sleep(seconds)
    counts = {}
    for c in INTERNAL:
        ok, o = ct(c, "cat /tmp/lbcount 2>/dev/null || echo ERR\n")
        v = o.strip().splitlines()[-1] if ok and o.strip() else "ERR"
        counts[c] = int(v) if v.isdigit() else None
    if any(v is None for v in counts.values()):
        rep.check(False, "UDP test servers started on the three internal hosts",
                  "Port 8080/udp is busy on an internal host - stop your own 'nc -luk 8080' servers.")
        return None
    rep.line("  [INFO] %d datagrams sent to 10.9.0.11:8080 -> received: %s" % (
        packets, ", ".join("%s=%d" % (INTERNAL[c], counts[c]) for c in INTERNAL)))
    return counts


def lb_rules(rep, mode):
    nat = [l for l in router_rules("nat").splitlines() if l.startswith("-A PREROUTING")]
    mine = [l for l in nat if "statistic" in l and ("--mode " + mode) in l and "DNAT" in l]
    dests = {ip for ip in INTERNAL.values() if any(ip in l for l in nat if "DNAT" in l and "8080" in l)}
    other = [l for l in nat if "statistic" in l and ("--mode " + mode) not in l]
    rep.check(bool(mine), "router nat/PREROUTING uses '-m statistic --mode %s' with DNAT" % mode,
              "Add your load-balancing rules to the nat table of the router.")
    rep.check(len(dests) == 3, "DNAT rules cover the three internal servers (.5, .6, .7)",
              "Only found: %s" % (", ".join(sorted(dests)) or "none"))
    rep.check(not other, "no leftover statistic rules of the other mode",
              "Clean the nat PREROUTING chain first: iptables -t nat -F PREROUTING")


def task5a(out):
    rep = Report(out)
    rep.line("\nTask 5 - load balancing, nth (round-robin) mode   (takes ~25 s)")
    if preflight(rep):
        lb_rules(rep, "nth")
        if rep.ok:
            c = lb_experiment(rep, 30)
            if c is not None:
                rep.check(all(9 <= v <= 11 for v in c.values()), "each server got 10 of 30 datagrams (+/-1)",
                          "The distribution is not equal - remember that each rule only sees the "
                          "packets the previous rules did not take.")
    finish(rep, "task5a", "Task 5 (nth)")


def task5b(out):
    rep = Report(out)
    rep.line("\nTask 5 - load balancing, random mode   (takes ~25 s)")
    if preflight(rep):
        lb_rules(rep, "random")
        if rep.ok:
            c = lb_experiment(rep, 60)
            if c is not None:
                rep.check(sum(c.values()) >= 57 and all(v >= 8 for v in c.values()),
                          "60 datagrams spread over the three servers (each >= 8, ~20 expected)",
                          "Check your probabilities: the 2nd rule only sees what the 1st rule left.")
    finish(rep, "task5b", "Task 5 (random)")


TASKS = [("1a", "Task 1.A  - hello kernel module", task1a),
         ("1b", "Task 1.B  - Netfilter firewall (block ping/telnet to the VM)", task1b),
         ("2a", "Task 2.A  - protecting the router", task2a),
         ("2b", "Task 2.B  - protecting the internal network", task2b),
         ("2c", "Task 2.C  - protecting internal servers", task2c),
         ("3b", "Task 3.B  - stateful firewall", task3b),
         ("4", "Task 4    - limiting network traffic", task4),
         ("5a", "Task 5    - load balancing, nth mode", task5a),
         ("5b", "Task 5    - load balancing, random mode", task5b)]

MENU = ("\n=== Firewall Exploration Lab - checker ===\n" +
        "".join("  %-3s %s\n" % (k, t) for k, t, _ in TASKS) +
        "  q   quit\nchoice> ")


# =================================================================== server
def clean(raw):
    return "".join(ch for ch in raw.decode("latin-1") if 32 <= ord(ch) < 127).strip().lower()


class Handler(socketserver.StreamRequestHandler):
    timeout = 600

    def handle(self):
        def out(text):
            self.wfile.write(text.encode("utf-8"))
            self.wfile.flush()

        try:
            while True:
                out(MENU)
                raw = self.rfile.readline(64)
                if not raw:
                    return
                choice = clean(raw).replace(".", "").replace("task", "").strip()
                if choice in ("q", "quit", "exit"):
                    out("bye\n")
                    return
                fn = {k: f for k, _, f in TASKS}.get(choice)
                if not fn:
                    if choice:
                        out("unknown choice\n")
                    continue
                if not LOCK.acquire(timeout=120):
                    out("Another check is running, try again in a minute.\n")
                    continue
                try:
                    out("checking, please wait ...\n")
                    fn(out)
                except (OSError, socket.timeout):
                    raise
                except Exception as e:  # never leak a traceback with paths/flags
                    out("\nInternal checker error (%s). Tell your instructor.\n" % e.__class__.__name__)
                finally:
                    LOCK.release()
        except (OSError, socket.timeout):
            return


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def verify_request(self, request, client_address):
        try:
            addr = ipaddress.ip_address(client_address[0])
        except ValueError:
            return False
        return any(addr in n for n in ALLOWED)


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
