"""Run the managed S-UI protocol matrix with official local binaries in an isolated fixture."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import time
from unittest.mock import patch
from urllib.request import urlopen

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import sui_nodes as nodes
from sui_probe import HIDDEN, matching_outbound, native_subscription


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


def available_port():
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def fixture_certificate(root):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "S-UI loopback fixture")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    certificate, private_key = root / "fixture.pem", root / "fixture-key.pem"
    certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private_key.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    return str(certificate), str(private_key), cert.fingerprint(hashes.SHA256()).hex()


def initialize_panel(binary, root, certificate, key, web_port, sub_base, sub_port):
    env = dict(os.environ, SUI_DB_FOLDER=str(root), SUI_LOG_LEVEL="warn")
    subprocess.run([binary, "admin", "-username", "matrix-fixture", "-password", "matrix-fixture-only"],
                   cwd=root, env=env, check=True, stdout=subprocess.DEVNULL, timeout=12, creationflags=HIDDEN)
    settings = {"webListen": "127.0.0.1", "webPort": str(web_port), "webPath": "/matrix/", "webCertFile": certificate,
                "webKeyFile": key, "subListen": "127.0.0.1", "subPort": str(sub_port), "subPath": "/sub/",
                "subCertFile": certificate, "subKeyFile": key, "subURI": sub_base}
    with closing(sqlite3.connect(next(root.glob("*.db")))) as db, db:
        for name, value in settings.items():
            db.execute("DELETE FROM settings WHERE key=?", (name,))
            db.execute("INSERT INTO settings(key,value) VALUES (?,?)", (name, value))
    return env


def stop(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=8)


def await_listener(port, process):
    until = time.monotonic() + 6
    while process.poll() is None and time.monotonic() < until:
        with closing(socket.socket()) as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(.08)
    raise RuntimeError("Fixture listener did not open")


def test_relay(root, core, proxy, origin_port, *, mihomo=False):
    port = available_port()
    path = root / ("mihomo-test.json" if mihomo else "sing-box-test.json")
    if mihomo:
        config = {"socks-port": port, "allow-lan": False, "bind-address": "127.0.0.1", "log-level": "warning",
                  "mode": "rule", "proxies": [{**proxy, "name": "matrix"}], "rules": ["MATCH,matrix"]}
        argv = [core, "-d", str(root), "-f", str(path)]
    else:
        config = {"log": {"level": "warn"}, "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": port}],
                  "outbounds": [proxy]}
        argv = [core, "run", "-c", str(path)]
    path.write_text(json.dumps(config), encoding="utf-8")
    with path.with_suffix(".log").open("wb") as output:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=output, creationflags=HIDDEN)
        try:
            await_listener(port, process)
            args = [shutil.which("curl.exe") or shutil.which("curl"), "-q", "--silent", "--noproxy", "",
                    "--max-time", "6", "--socks5-hostname", f"127.0.0.1:{port}", "--output", os.devnull,
                    "--write-out", "%{http_code}", f"http://127.0.0.1:{origin_port}/"]
            result = subprocess.run(args, capture_output=True, timeout=9, creationflags=HIDDEN)
            return result.returncode == 0 and result.stdout == b"204"
        finally:
            stop(process)


def check_profiles(session, root, args, sub_base, origin_port, cert_pin):
    failures = []
    reality_ids = set()
    for index, profile in enumerate(nodes.PROFILES):
        if args.only and profile not in args.only:
            continue
        port = available_port()
        wire = ["create", "协议 · " + nodes.profile_label(profile), "用户 · " + nodes.NEW_USER, "端口 · " + str(port)]
        if profile.endswith("-reality"):
            wire.append("REALITY 握手域名 · " + args.reality_host)
        record = {"clients": []}
        plan = nodes.make_plan(record, wire, f"{index:032x}")
        saved = nodes.save_node(session, record, plan, root)
        account = nodes.find(session.rows("clients"), "name", plan["username"])
        client = session.rows("clients", account["id"])[0]
        inbound = session.rows("inbounds", client["inbounds"][0])[0]
        key = nodes.credential_key(profile, inbound["type"])
        endpoint = sub_base + client["name"]
        reality_client = None
        if profile.endswith("-reality"):
            reality_ids.add(inbound["tls_id"])
            reality_client = nodes.find(session.rows("tls"), "id", inbound["tls_id"])["client"]
        outbound = matching_outbound(native_subscription(endpoint), session.host, inbound, client["config"][key],
                                     reality_client)
        subs = saved["subscriptions"]
        row = {"profile": profile, "Sub": subs["sub"]["verified"], "Clash": subs["clash"]["verified"],
               "sing-box": bool(outbound) and test_relay(root, args.sing_box, outbound, origin_port)}
        if args.mihomo:
            with urlopen(endpoint + "?format=clash", timeout=7) as response:
                exported = yaml.safe_load(response.read())["proxies"]
            proxy = next(item for item in exported if item.get("port") == port)
            if proxy.get("tls") and not proxy.get("reality-opts"):
                proxy.setdefault("fingerprint", cert_pin)
            row["Mihomo"] = test_relay(root, args.mihomo, proxy, origin_port, mihomo=True)
        print(json.dumps(row, ensure_ascii=False), flush=True)
        if not all(value for key, value in row.items() if key != "profile"):
            failures.append(profile)
    if len(reality_ids) > 1:
        failures.append("REALITY profiles for the same target were not reused")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", required=True, type=lambda path: str(Path(path).resolve(strict=True)))
    parser.add_argument("--sing-box", required=True, type=lambda path: str(Path(path).resolve(strict=True)))
    parser.add_argument("--mihomo", type=lambda path: str(Path(path).resolve(strict=True)))
    parser.add_argument("--reality-host", default=nodes.REALITY_HOST)
    parser.add_argument("--only", choices=nodes.PROFILES, nargs="+")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sui-matrix-") as directory:
        root = Path(directory)
        cert, key, pin = fixture_certificate(root)
        web_port, sub_port = available_port(), available_port()
        sub_base = f"https://127.0.0.1:{sub_port}/sub/"
        env = initialize_panel(args.panel, root, cert, key, web_port, sub_base, sub_port)
        receipt = {"panel": "s-ui", "public": True, "https": True, "url": f"https://127.0.0.1:{web_port}/matrix/",
                   "admin": "matrix-fixture", "password": "matrix-fixture-only", "cert": cert, "key": key}
        with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin, (root / "panel.log").open("wb") as output:
            thread = Thread(target=origin.serve_forever, daemon=True)
            thread.start()
            panel = subprocess.Popen([args.panel], cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=output,
                                     stderr=output, creationflags=HIDDEN)
            try:
                await_listener(web_port, panel)
                await_listener(sub_port, panel)
                with patch.dict(os.environ, {"SSL_CERT_FILE": cert}), patch.object(
                        nodes, "verify_node", return_value={"verified": False}):
                    session = nodes.SuiSession(receipt)
                    session.context = ssl.create_default_context(cafile=cert)
                    with session:
                        failed = check_profiles(session, root, args, sub_base, origin.server_port, pin)
            finally:
                stop(panel)
                origin.shutdown()
                thread.join(timeout=5)
    if failed:
        raise SystemExit("Failed profiles: " + ", ".join(failed))


if __name__ == "__main__":
    main()
