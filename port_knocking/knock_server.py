#!/usr/bin/env python3
"""Port knocking server for protecting a service until the correct knock sequence is received."""
import argparse
import logging
import socket
import time
import select
import subprocess

DEFAULT_KNOCK_SEQUENCE = [1234, 5678, 9012]
DEFAULT_PROTECTED_PORT = 2222
DEFAULT_SEQUENCE_WINDOW = 10.0

ALLOW_SECONDS = 30.0


def setup_logging():
    # Sets up console logging for knock events and firewall changes.
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
        handlers=[logging.StreamHandler()],
    )


def open_protected_port(protected_port, src_ip=None):
    # Adds an iptables rule to temporarily allow access to the protected port.
    rule = ["iptables", "-I", "INPUT", "-p", "tcp", "--dport", str(protected_port)]
    if src_ip:
        rule += ["-s", str(src_ip)]
    rule += ["-j", "ACCEPT"]
    r = subprocess.run(rule, capture_output=True, text=True)
    if r.returncode != 0:
        logging.info("%s", r.stderr.strip())
    logging.info("Opened firewall for port %s%s", protected_port, f" for {src_ip}" if src_ip else "")


def close_protected_port(protected_port, src_ip=None):
    # Removes matching iptables allow rules so the protected port is closed again.
    while True:
        rule = ["iptables", "-D", "INPUT", "-p", "tcp", "--dport", str(protected_port)]
        if src_ip:
            rule += ["-s", str(src_ip)]
        rule += ["-j", "ACCEPT"]
        r = subprocess.run(rule, capture_output=True, text=True)
        if r.returncode != 0:
            break
    logging.info("Closed firewall for port %s%s", protected_port, f" for {src_ip}" if src_ip else "")


def listen_for_knocks(sequence, window_seconds, protected_port):
    # Listens on each knock port and tracks client progress through the sequence.
    logger = logging.getLogger("KnockServer")
    logger.info("Listening for knocks: %s", sequence)
    logger.info("Protected port: %s", protected_port)

    socks = {}
    for p in sequence:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", p))
        socks[s] = p

    progress = {}
    unlocked_until = {}

    close_protected_port(protected_port)

    while True:
        now = time.time()

        # Re-close access for clients whose temporary access window has expired.
        expired = [ip for ip, until in unlocked_until.items() if now >= until]
        for ip in expired:
            close_protected_port(protected_port, ip)
            unlocked_until.pop(ip, None)

        rlist, _, _ = select.select(list(socks.keys()), [], [], 1.0)
        for s in rlist:
            try:
                data, addr = s.recvfrom(2048)
            except OSError:
                continue

            src_ip = addr[0]
            port = socks[s]
            idx, start_ts = progress.get(src_ip, (0, None))

            if idx == 0:
                start_ts = now

            if start_ts is None or (now - start_ts) > window_seconds:
                idx, start_ts = (0, now)

            expected = sequence[idx]

            # Advance the client through the sequence only if the correct port was knocked.
            if port == expected:
                idx += 1
                progress[src_ip] = (idx, start_ts)
                if idx == len(sequence):
                    open_protected_port(protected_port, src_ip)
                    unlocked_until[src_ip] = now + ALLOW_SECONDS
                    progress.pop(src_ip, None)
                    logger.info("Sequence OK from %s", src_ip)
            else:
                progress[src_ip] = (1, now) if port == sequence[0] else (0, None)


def parse_args():
    # Allows the knock sequence, protected port, and timing window to be configured.
    parser = argparse.ArgumentParser(description="Port knocking server starter")
    parser.add_argument(
        "--sequence",
        default=",".join(str(port) for port in DEFAULT_KNOCK_SEQUENCE),
        help="Comma-separated knock ports",
    )
    parser.add_argument(
        "--protected-port",
        type=int,
        default=DEFAULT_PROTECTED_PORT,
        help="Protected service port",
    )
    parser.add_argument(
        "--window",
        type=float,
        default=DEFAULT_SEQUENCE_WINDOW,
        help="Seconds allowed to complete the sequence",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    setup_logging()

    try:
        sequence = [int(port) for port in args.sequence.split(",")]
    except ValueError:
        raise SystemExit("Invalid sequence. Use comma-separated integers.")

    listen_for_knocks(sequence, args.window, args.protected_port)


if __name__ == "__main__":
    main()