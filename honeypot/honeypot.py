#!/usr/bin/env python3
"""
SSH Honeypot using Paramiko.
Logs:
- connection metadata (IP/port)
- username/password attempts
- command attempts (exec requests)
- session open/close + duration
"""

import os
import socket
import threading
import time
from typing import Optional

import paramiko

from logger import create_logger

HOST = "0.0.0.0"
PORT = int(os.environ.get("HONEYPOT_PORT", "22"))

BANNER = os.environ.get(
    "HONEYPOT_BANNER",
    "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
)

HOST_KEY_PATH = os.environ.get("HONEYPOT_HOSTKEY", "/app/keys/ssh_host_rsa_key")

paramiko.util.log_to_file("/dev/null")


class SSHHoneypotServer(paramiko.ServerInterface):
    # Paramiko server interface that records SSH authentication and session activity.
    def __init__(self, logger, client_ip: str, client_port: int):
        self.logger = logger
        self.client_ip = client_ip
        self.client_port = client_port
        self.username: Optional[str] = None
        self.shell_requested = threading.Event()

    def get_allowed_auths(self, username):
        return "password,keyboard-interactive"

    def check_auth_none(self, username: str):
        self.username = username
        self.logger.info(
            "AUTH_ATTEMPT method=none src=%s:%s username=%r result=FAIL",
            self.client_ip,
            self.client_port,
            username,
        )
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username: str, password: str):
        # Logs attempted username/password pairs without granting access.
        self.username = username
        self.logger.info(
            "AUTH_ATTEMPT method=password src=%s:%s username=%r password=%r result=FAIL",
            self.client_ip,
            self.client_port,
            username,
            password,
        )
        time.sleep(0.4)
        return paramiko.AUTH_FAILED

    def check_auth_interactive(self, username, submethods):
        self.username = username
        self.logger.info(
            "AUTH_ATTEMPT method=keyboard-interactive src=%s:%s username=%r result=FAIL",
            self.client_ip,
            self.client_port,
            username,
        )

        def handler(title, instructions, prompt_list):
            return [""] * len(prompt_list)

        return handler

    def check_channel_request(self, kind: str, chanid: int):
        # Allows session requests so the client interaction looks realistic.
        if kind == "session":
            self.logger.info(
                "SESSION_REQUEST src=%s:%s username=%r kind=%s",
                self.client_ip,
                self.client_port,
                self.username,
                kind,
            )
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        # Logs commands attempted by the connecting client.
        cmd = command.decode(errors="ignore") if isinstance(command, (bytes, bytearray)) else str(command)
        self.logger.info(
            "EXEC_REQUEST src=%s:%s username=%r cmd=%r",
            self.client_ip,
            self.client_port,
            self.username,
            cmd,
        )
        try:
            channel.send(b"bash: command not found\n")
        except Exception:
            pass
        return True

    def check_channel_shell_request(self, channel):
        self.logger.info(
            "SHELL_REQUEST src=%s:%s username=%r",
            self.client_ip,
            self.client_port,
            self.username,
        )
        self.shell_requested.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        self.logger.info(
            "PTY_REQUEST src=%s:%s username=%r term=%r size=%sx%s",
            self.client_ip,
            self.client_port,
            self.username,
            term,
            width,
            height,
        )
        return True


def handle_client(client_sock: socket.socket, addr, logger):
    # Handles one SSH client connection and logs all interaction details.
    client_ip, client_port = addr[0], addr[1]
    start = time.time()
    logger.info("CONNECT src=%s:%s", client_ip, client_port)

    transport = None
    chan = None
    try:
        host_key = paramiko.RSAKey(filename=HOST_KEY_PATH)

        transport = paramiko.Transport(client_sock)
        transport.local_version = BANNER
        transport.add_server_key(host_key)

        server = SSHHoneypotServer(logger, client_ip, client_port)
        transport.start_server(server=server)

        for _ in range(60):
            if not transport.is_active():
                break
            time.sleep(0.1)

        chan = transport.accept(1)

        if server.shell_requested.wait(1.0) and chan is not None:
            try:
                chan.send(b"Permission denied.\n")
            except Exception:
                pass

        if chan is not None:
            try:
                chan.close()
            except Exception:
                pass

    except Exception as e:
        logger.info("ERROR src=%s:%s err=%r", client_ip, client_port, str(e))
    finally:
        dur = round(time.time() - start, 3)
        logger.info("DISCONNECT src=%s:%s duration_s=%s", client_ip, client_port, dur)
        try:
            if transport:
                transport.close()
        except Exception:
            pass
        try:
            client_sock.close()
        except Exception:
            pass


def main():
    logger = create_logger("Honeypot")
    logger.info("STARTUP listen=%s:%s banner=%r", HOST, PORT, BANNER)

    # Starts the fake SSH listener and handles each connection in a separate thread.
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((HOST, PORT))
    server_sock.listen(100)

    while True:
        client, addr = server_sock.accept()
        t = threading.Thread(target=handle_client, args=(client, addr, logger), daemon=True)
        t.start()


if __name__ == "__main__":
    main()