#!/usr/bin/env python3
"""Stage 4 on a real network: direct-connection attempts between a public host and a home NAT.

  public host (e.g. OCI):  sudo python3 lab/run_real.py server --public-ip 1.2.3.4
  behind the home NAT:     python3 lab/run_real.py client --server 1.2.3.4 --token TOKEN \\
                               --network home [--attempts 100] [--out results/stage4_real.csv]

The server side runs the STUN server, coordination server and relay, plus agent B, one attempt at
a time when the client asks for it. The client side runs agent A (no root needed) and writes the
CSV: natA,natB,attempt,success,time_to_connect_ms,probes_sent,path, defined as in the lab
(run_stage2.sh): success = both sides got an authenticated answer over the direct path within
3 s, time = the slower side's, probes = both sides' sum. natB is "public-host": a host with its
own public IP behind a stateful firewall, which lets in only answers to what it sent.

Two rows per network, --attempts each: "<network>" without port mapping, so that it shows hole
punching alone, and "<network>+portmap" with the agent's default (PCP, NAT-PMP, UPnP).

Ports to open on the public host: TCP 50051 (signaling) and 3491 (this script), UDP 3478, 3479
(STUN) and 3480 (relay). Do NOT open the agents' own ports: hole punching must do that.
Signaling is not encrypted yet, so stop the server and close the ports after the measurement.

Why the server needs root: a cloud host's public IP is usually not on any of its interfaces (the
provider translates it), so agent B on that host could not reach the servers at the public
address that agent A uses. The script puts the address on the loopback interface while it runs
and removes it afterwards. Nothing else on the host is changed.
"""
import argparse
import csv
import hmac
import ipaddress
import json
import os
import random
import secrets
import signal
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.environ.get("PIERCE_BUILD", os.path.join(HERE, "..", "build"))
COORD, STUN, STUN_ALT, RELAY, CONTROL = 50051, 3478, 3479, 3480, 3491
FIELDS = ["natA", "natB", "attempt", "success", "time_to_connect_ms", "probes_sent", "path"]
NAT_B = "public-host"
# Each attempt gets a new local port, so that no attempt meets NAT state left by an earlier one
# (see run_stage2.sh). The sides use different ranges on purpose: two hosts running Docker both
# have 172.17.0.1, so with equal port numbers an agent probing the peer's 172.17.0.1 candidate
# would reach itself and take that for a connection.
PORTS_A, PORTS_B = (20000, 24999), (25000, 29999)
AGENT_LIMIT_S = 40  # longer than signaling + direct attempt + relay can take


def ports(bounds):
    lo, hi = bounds
    p = random.randint(lo, hi)
    while True:
        yield p
        p = p + 1 if p < hi else lo


def binary(name: str) -> str:
    path = os.path.join(BUILD, name)
    if not os.access(path, os.X_OK):
        sys.exit(f"missing {path}: cmake -B build && cmake --build build")
    return path


def start_agent(server_ip: str, me: str, peer: str, port: int, extra: list[str]):
    return subprocess.Popen(
        [binary("pierce-agent"), "--coord", f"{server_ip}:{COORD}", "--stun", f"{server_ip}:{STUN}",
         "--id", me, "--peer", peer, "--port", str(port), *extra],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finish_agent(proc) -> tuple[str, str]:
    """The agent's result line and its stderr."""
    try:
        out, err = proc.communicate(timeout=AGENT_LIMIT_S)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
    return (out.strip().splitlines() or ["0,,0,none,"])[-1], err.strip()


def ids(tag: str) -> tuple[str, str]:
    return f"a-{tag}", f"b-{tag}"


def mode_args(mode: str) -> list[str]:
    # "relay" gives the direct attempt no time, which leaves only the relay: a check that the
    # fallback works before the measurement depends on it.
    return ["--timeout-ms", "0"] if mode == "relay" else []


# --- messages: one JSON object per line ---------------------------------------------------------

def send(f, **msg) -> None:
    f.write(json.dumps(msg) + "\n")
    f.flush()


def receive(f):
    line = f.readline(4096)
    if not line:
        return None
    try:
        msg = json.loads(line)
    except ValueError:
        return None
    return msg if isinstance(msg, dict) else None


# --- server -------------------------------------------------------------------------------------

def is_local(ip: str) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind((ip, 0))
            return True
        except OSError:
            return False


def server(args) -> None:
    ip = str(ipaddress.IPv4Address(args.public_ip))
    token = secrets.token_hex(8)
    relay_secret = secrets.token_hex(32)
    commands = [
        [binary("stun_server"), "--ip", "0.0.0.0"],
        [binary("pierce-relay"), "--listen", f"0.0.0.0:{RELAY}", "--secret", relay_secret],
        [binary("pierce-coord"), "--listen", f"0.0.0.0:{COORD}", "--relay", f"{ip}:{RELAY}",
         "--relay-secret", relay_secret],
    ]
    binary("pierce-agent")
    # Turn a kill or a closed terminal into a normal exit, so the cleanup below runs.
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: sys.exit(1))
    added, procs = False, []
    try:
        if not is_local(ip):
            if os.geteuid() != 0:
                sys.exit("run the server with sudo (it puts the public IP on lo while it runs)")
            subprocess.run(["ip", "addr", "add", f"{ip}/32", "dev", "lo"], check=True)
            added = True
        for cmd in commands:
            procs.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL))
        time.sleep(0.5)
        for cmd, p in zip(commands, procs):
            if p.poll() is not None:
                sys.exit(f"{os.path.basename(cmd[0])} did not start (port already in use?)")
        with socket.create_server(("0.0.0.0", CONTROL)) as listener:
            print(f"\nready. On the machine behind the NAT, run:\n\n  python3 lab/run_real.py client"
                  f" --server {ip} --token {token} --network home\n\nCtrl-C stops the servers.",
                  flush=True)
            port = ports(PORTS_B)
            while True:
                conn, _ = listener.accept()
                conn.settimeout(120)  # a client that went away must not block the next one
                try:
                    with conn, conn.makefile("rw") as f:
                        serve_client(f, ip, token, port, commands, procs)
                except OSError as e:
                    print(f"client connection: {e}", flush=True)
    except KeyboardInterrupt:
        print()
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait()
        if added:
            subprocess.run(["ip", "addr", "del", f"{ip}/32", "dev", "lo"], check=False)


def serve_client(f, ip, token, port, commands, procs) -> None:
    hello = receive(f)
    if not hello or not hmac.compare_digest(str(hello.get("token", "")).encode(), token.encode()):
        send(f, error="wrong token")
        return
    send(f, ok=True)
    print("client connected", flush=True)
    # The client only picks a tag and a mode; it cannot pass arguments to the agent.
    while (msg := receive(f)) is not None:
        tag, mode = msg.get("tag"), msg.get("mode")
        if not isinstance(tag, str) or not tag.isalnum() or mode not in ("direct", "relay"):
            send(f, error="bad request")
            return
        for cmd, p in zip(commands, procs):
            if p.poll() is not None:
                send(f, error=f"{os.path.basename(cmd[0])} has stopped on the server")
                return
        a, b = ids(tag)
        # B has no router to ask for a port, so no port mapping on this side.
        proc = start_agent(ip, b, a, next(port), ["--portmap", "off", *mode_args(mode)])
        try:
            send(f, go=True)
            line, err = finish_agent(proc)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        send(f, line=line, err=err[-1000:])
    print("client finished", flush=True)


# --- client -------------------------------------------------------------------------------------

def parse_line(line: str):
    """The agent's "direct,time_to_connect_ms,probes_sent,path,remote"."""
    direct, ms, probes, path, remote = line.split(",", 4)
    return direct == "1", int(ms) if ms else None, int(probes or 0), path, remote


def combine(line_a: str, line_b: str) -> dict:
    """One CSV row's result fields from both agents' lines, by run_stage2.sh's rules."""
    ok_a, ms_a, n_a, path_a, _ = parse_line(line_a)
    ok_b, ms_b, n_b, path_b, _ = parse_line(line_b)
    if ok_a and ok_b:
        path = "direct"
    elif path_a.startswith("relay") and path_b.startswith("relay"):
        path = "relay-tls" if "relay-tls" in (path_a, path_b) else "relay"
    else:
        path = "none"
    return {"success": int(path == "direct"), "probes_sent": n_a + n_b, "path": path,
            "time_to_connect_ms": "" if path == "none" else max(ms_a, ms_b)}


def side_path(line_a: str, line_b: str, server_ip: str) -> str | None:
    """The address a direct path used if it was not the public internet, else None.

    The agents offer every interface's address, so with e.g. Tailscale on both hosts they would
    happily connect through it, and the attempt would say nothing about the NAT."""
    ok_a, _, _, _, remote_a = parse_line(line_a)
    ok_b, _, _, _, remote_b = parse_line(line_b)
    if ok_a and remote_a.rpartition(":")[0] != server_ip:
        return remote_a
    if ok_b and not ipaddress.ip_address(remote_b.rpartition(":")[0].strip("[]")).is_global:
        return remote_b
    return None


def other_rows(path: str, network: str) -> list[dict]:
    """Rows of earlier runs to keep: everything but this network's."""
    if not os.path.exists(path):
        return []
    with open(path, newline="") as f:
        return [r for r in csv.DictReader(f) if r["natA"] not in (network, f"{network}+portmap")]


def client(args) -> None:
    ip = str(ipaddress.IPv4Address(args.server))
    binary("pierce-agent")
    try:
        conn = socket.create_connection((ip, CONTROL), timeout=5)
        socket.create_connection((ip, COORD), timeout=5).close()
    except OSError as e:
        sys.exit(f"cannot reach {ip} on TCP {CONTROL} and {COORD}: {e}\n"
                 "Is the server running, and are the ports open in iptables AND the cloud's"
                 " security list?")
    conn.settimeout(AGENT_LIMIT_S + 20)
    port = ports(PORTS_A)
    session = secrets.token_hex(4)  # so a restarted client never meets an old attempt's agent

    with conn, conn.makefile("rw") as f:
        def ask(**msg) -> dict:
            send(f, **msg)
            return answer()

        def answer() -> dict:
            r = receive(f)
            if r is None or "error" in r:
                sys.exit(f"server: {r['error'] if r else 'connection closed'}")
            return r

        def attempt(tag: str, mode: str, extra: list[str]) -> tuple[str, str, str]:
            a, b = ids(tag)
            ask(tag=tag, mode=mode)  # B starts now; so do we
            proc = start_agent(ip, a, b, next(port), [*extra, *mode_args(mode)])
            line, err = finish_agent(proc)
            r = answer()
            return line, r["line"], f"  A: {err or '-'}\n  B: {r['err'] or '-'}"

        ask(token=args.token)
        line_a, line_b, errors = attempt(f"{session}check", "relay", ["--portmap", "off"])
        if "no STUN response" in errors:
            sys.exit(f"no answer from the STUN server: open UDP {STUN} and {STUN_ALT}\n{errors}")
        if combine(line_a, line_b)["path"] != "relay":
            sys.exit(f"the relay does not work: open UDP {RELAY}\n  {line_a}\n  {line_b}\n{errors}")
        print("check: signaling, STUN and relay work", flush=True)

        kept = other_rows(args.out, args.network)
        with open(args.out, "w", newline="") as out:
            w = csv.DictWriter(out, FIELDS, lineterminator="\n")
            w.writeheader()
            w.writerows(kept)
            for label, extra in ((args.network, ["--portmap", "off"]),
                                 (f"{args.network}+portmap", [])):
                paths: dict[str, int] = {}
                seen = set()
                for i in range(1, args.attempts + 1):
                    tag = f"{session}{'m' if '+' in label else 'n'}{i}"
                    line_a, line_b, errors = attempt(tag, "direct", extra)
                    if via := side_path(line_a, line_b, ip):
                        sys.exit(f"attempt {i} connected through {via}, not through the NAT.\n"
                                 "Turn off the VPN both hosts share (e.g. sudo tailscale down on"
                                 " one of them) and run again.")
                    row = combine(line_a, line_b)
                    w.writerow({"natA": label, "natB": NAT_B, "attempt": i, **row})
                    out.flush()
                    paths[row["path"]] = paths.get(row["path"], 0) + 1
                    if row["path"] == "direct":
                        seen.add(parse_line(line_b)[4].rpartition(":")[0])
                    print(f"{label} {i}/{args.attempts}: {row['path']}"
                          f" {row['time_to_connect_ms'] or '-'} ms", flush=True)
                    if row["path"] != "direct":
                        print(errors, flush=True)
                summary = ", ".join(f"{n} {p}" for p, n in sorted(paths.items()))
                # Shown, not written to the CSV: the home's public address is nobody's business.
                print(f"{label}: {summary}; {len(seen)} different public IP(s) seen", flush=True)
    print(f"wrote {args.out}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="role", required=True)
    s = sub.add_parser("server", help="on the public host")
    s.add_argument("--public-ip", required=True)
    c = sub.add_parser("client", help="behind the NAT")
    c.add_argument("--server", required=True, help="the server's public IP")
    c.add_argument("--token", required=True, help="printed by the server")
    c.add_argument("--network", required=True, help="label for the CSV, e.g. home")
    c.add_argument("--attempts", type=int, default=100)
    c.add_argument("--out", default=os.path.join(HERE, "..", "results", "stage4_real.csv"))
    args = ap.parse_args()
    server(args) if args.role == "server" else client(args)


if __name__ == "__main__":
    main()
