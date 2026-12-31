#!/usr/bin/env python3
"""Fake Tailscale API and ControlD resolver for systemd-in-container.sh.

Listens on 127.0.0.1:443 with DIR/api.crt and DIR/api.key. It accepts only the
placeholder credentials and keeps the DNS configuration in
DIR/dns-configuration.json. DNS over HTTPS answers until DIR/controld-down
exists. Each request is logged to DIR/requests.log as method, path and status.
"""
import argparse
import base64
import http.server
import json
import ssl
import struct
import urllib.parse
from pathlib import Path

TOKEN = "fake-token"
CREDENTIALS = {
    "grant_type": "client_credentials",
    "client_id": "YOUR_CLIENT_ID",
    "client_secret": "YOUR_CLIENT_SECRET",
    "scope": "dns",
}
CONFIGURATION = {
    "nameservers": [{"address": "https://dns.controld.com/profile"}],
    "preferences": {"overrideLocalDNS": True, "magicDNS": True},
}
DNS_PATH = "/api/v2/tailnet/-/dns/configuration"


def dns_answer(encoded):
    query = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    header = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    record = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + bytes([192, 0, 2, 1])
    return header + query[12:] + record


class Handler(http.server.BaseHTTPRequestHandler):
    directory: Path

    def reply(self, status, body=b"", content_type="application/json"):
        with (self.directory / "requests.log").open("a") as log:
            log.write(f"{self.command} {urllib.parse.urlparse(self.path).path} {status}\n")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        return self.headers.get("Authorization") == f"Bearer {TOKEN}"

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        host = self.headers.get("Host")
        if host == "dns.controld.com" and url.path == "/profile":
            if (self.directory / "controld-down").exists():
                self.reply(503)
            else:
                self.reply(200, dns_answer(urllib.parse.parse_qs(url.query)["dns"][0]), "application/dns-message")
        elif host == "api.tailscale.com" and url.path == DNS_PATH:
            if self.authorized():
                self.reply(200, (self.directory / "dns-configuration.json").read_bytes())
            else:
                self.reply(401)
        else:
            self.reply(404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.headers.get("Host") != "api.tailscale.com":
            self.reply(404)
        elif self.path == "/api/v2/oauth/token":
            if dict(urllib.parse.parse_qsl(body.decode())) == CREDENTIALS:
                self.reply(200, json.dumps({"access_token": TOKEN}).encode())
            else:
                self.reply(401)
        elif self.path == DNS_PATH:
            if self.authorized():
                (self.directory / "dns-configuration.json").write_text(json.dumps(json.loads(body)))
                self.reply(200)
            else:
                self.reply(401)
        else:
            self.reply(404)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    Handler.directory = parser.parse_args().directory
    (Handler.directory / "dns-configuration.json").write_text(json.dumps(CONFIGURATION))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(Handler.directory / "api.crt", Handler.directory / "api.key")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 443), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    (Handler.directory / "ready").touch()
    server.serve_forever()


if __name__ == "__main__":
    main()
