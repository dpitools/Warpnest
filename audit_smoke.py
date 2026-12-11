"""Local-only smoke checks for the built Windows app; never register or dial a VPN."""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent
BINARY = ROOT / "warpnest-windows-amd64.exe"
FLAGS = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}


def main():
    with tempfile.TemporaryDirectory(prefix="smoke-", dir=ROOT / ".cache") as tmp:
        data = Path(tmp) / "data"
        subprocess.run([str(BINARY), "-data", str(data), "-profile-save", "smoke",
                        "-engine", "sstp", "-sstp-host", "saved.example",
                        "-sstp-user", "custom", "-h2=false"], check=True,
                       capture_output=True, **FLAGS)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        log_path = data.parent / "server.log"
        log_file = open(log_path, "w", encoding="utf-8")
        proc = subprocess.Popen([str(BINARY), "-data", str(data), "-profile", "smoke",
                                 "-listen", f"127.0.0.1:{port}", "-open=false", "-h2=true"],
                                stdout=log_file, stderr=log_file, **FLAGS)
        # Do not inherit HTTP proxy settings for loopback traffic.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            deadline = time.monotonic() + 15
            while True:
                try:
                    page = opener.open(base, timeout=1).read().decode()
                    break
                except (OSError, urllib.error.URLError):
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("GUI failed to start")
                    time.sleep(0.05)
            tokens = re.findall(r"[a-f0-9]{32}", page)
            assert tokens, "GUI token missing"
            token = tokens[0]

            def request(route, body=None, auth=True, origin=None):
                headers = {"Content-Type": "application/json", "Connection": "close"}
                if auth:
                    headers["X-Warpnest-Token"] = token
                if origin:
                    headers["Origin"] = origin
                raw = None if body is None else body.encode()
                req = urllib.request.Request(base + route, data=raw, headers=headers)
                try:
                    with opener.open(req, timeout=4) as resp:
                        return resp.status, json.load(resp)
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read())

            code, status = request("/api/status")
            assert code == 200, status
            opts = status["options"]
            assert opts["engine"] == "sstp" and opts["sstp_host"] == "saved.example", opts
            assert opts["sstp_user"] == "custom" and opts["use_http2"] is True, opts
            assert "sstp_pass" not in opts and "lantern_auth" not in opts, opts
            assert request("/api/status", auth=False)[0] == 403
            assert request("/api/status", origin="https://example.com")[0] == 403
            assert request("/api/register", "{")[0] == 400
            assert request("/api/start", "{")[0] == 400
            code, _ = request("/api/start", '{"engine":"wg"}')
            assert code == 409
            assert request("/api/status")[1]["options"]["engine"] == "sstp", "failed Start changed saved options"
            try:
                stop_result = request("/api/stop", "{}")
                assert stop_result[0] == 200, stop_result
            except OSError:
                time.sleep(0.1)
                print("app process exit:", proc.poll())
                try:
                    print("post-reset status:", request("/api/status"))
                except Exception as exc:
                    print("post-reset status failed:", exc)
                raise
            assert request("/api/status")[1]["running"] is False
            # Unread POST bodies used to reset Stop responses on Windows.
            for _ in range(30):
                assert request("/api/stop", "{}")[0] == 200
            code, stats = request("/api/sstp/stats")
            assert code == 200 and stats["connected"] is False and stats["phase"] == "idle", stats
            print("PASS: GUI startup, profile/flag precedence, secret redaction, token/origin guards, malformed JSON, failed Start, Stop")
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            log_file.close()


if __name__ == "__main__":
    main()
