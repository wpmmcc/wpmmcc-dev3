#!/usr/bin/env python3
"""
Real Headless Chrome CDP UI acceptance test for `apps/org-console` + `apps/org-server`.
Supports either spawning a local `wpmmcc-org-server` binary or targeting an already-running
instance via `--origin http://...` with `--login` / `--password`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def find_chrome_binary() -> str:
    candidates = [
        os.environ.get("CHROME_BIN", ""),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        shutil.which("google-chrome") or "",
        shutil.which("chromium") or "",
        shutil.which("chromium-browser") or "",
    ]
    for path in candidates:
        if path and Path(path).exists():
            return path
    raise RuntimeError("No Chrome/Chromium binary found for headless UI test")


def clean_no_proxy_env() -> dict[str, str]:
    env = dict(os.environ)
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        env.pop(k, None)
    env["NO_PROXY"] = "*"
    env["no_proxy"] = "*"
    return env


class CDPClient:
    def __init__(self, ws_url: str) -> None:
        from urllib.parse import urlparse

        parsed = urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        self.sock = socket.create_connection((host, port), timeout=15)
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP handshake failed")
            buf += chunk
        accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        if accept.encode() not in buf:
            raise RuntimeError("CDP Sec-WebSocket-Accept mismatch")
        self._buf = buf.split(b"\r\n\r\n", 1)[1]
        self._next_id = 1
        self.uncaught_js_errors: list[str] = []
        self.call("Runtime.enable")
        self.call("Page.enable")

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("WebSocket closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _read_frame(self) -> tuple[int, bytes]:
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length)
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x9:  # ping -> pong
                self._send_frame(0xA, payload)
                continue
            if opcode == 0x8:
                raise EOFError("WebSocket close frame")
            return opcode, payload

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = secrets.token_bytes(4)
        header = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def call(self, method: str, params: dict | None = None, timeout: float = 30.0) -> dict:
        cid = self._next_id
        self._next_id += 1
        msg = json.dumps({"id": cid, "method": method, "params": params or {}}).encode("utf-8")
        self._send_frame(0x1, msg)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            _, raw = self._read_frame()
            data = json.loads(raw.decode("utf-8"))
            if data.get("method") == "Runtime.exceptionThrown":
                self.uncaught_js_errors.append(json.dumps(data.get("params", {})))
            if data.get("id") == cid:
                if "error" in data:
                    raise RuntimeError(f"CDP error for {method}: {data['error']}")
                return data.get("result", {})
        raise TimeoutError(f"CDP call timeout: {method}")

    def navigate(self, url: str) -> None:
        self.call("Page.navigate", {"url": url})

    def wait_for(self, js_expr: str, timeout: float = 20.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            res = self.call(
                "Runtime.evaluate",
                {"expression": f"Boolean({js_expr})", "returnByValue": True},
            )
            if res.get("result", {}).get("value") is True:
                return
            time.sleep(0.1)
        raise TimeoutError(f"Timed out waiting for {js_expr}")

    def eval_js(self, expr: str, timeout: float = 60.0):
        res = self.call(
            "Runtime.evaluate",
            {
                "expression": expr,
                "awaitPromise": True,
                "returnByValue": True,
            },
            timeout=timeout,
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def generate_ed25519_keypair_b64(tmp_dir: Path) -> tuple[Path, str]:
    priv_pem = tmp_dir / "issuer_ed25519.pem"
    pub_der = tmp_dir / "issuer_ed25519.pub.der"
    subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(priv_pem)], check=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv_pem), "-pubout", "-outform", "DER", "-out", str(pub_der)], check=True)
    raw_pub = pub_der.read_bytes()[-32:]
    return priv_pem, base64.b64encode(raw_pub).decode("ascii")


def sign_org_license(
    priv_pem: Path,
    pub_b64: str,
    license_id: str,
    order_id: str,
    org_instance_id: str,
    organization_id: str,
    issued_at: str,
    expires_at: str,
) -> dict:
    payload = {
        "schema_version": 1,
        "license_id": license_id,
        "order_id": order_id,
        "org_instance_id": org_instance_id,
        "organization_id": organization_id,
        "plan_sku": "org_instance_annual",
        "buyer_grants_org_admin": False,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    msg = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(msg)
        msg_path = Path(tf.name)
    sig_path = msg_path.with_suffix(".sig")
    try:
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_pem), "-rawin", "-in", str(msg_path), "-out", str(sig_path)],
            check=True,
        )
        sig_b64 = base64.b64encode(sig_path.read_bytes()).decode("ascii")
    finally:
        msg_path.unlink(missing_ok=True)
        sig_path.unlink(missing_ok=True)
    return {
        "payload": payload,
        "issuer_public_key_b64": pub_b64,
        "signature_b64": sig_b64,
    }


def run_browser_exercise(
    origin: str,
    login_handle: str,
    password: str,
    allow_mutation: bool = True,
    renew_license_json: str | None = None,
) -> dict:
    port = pick_free_port()
    with tempfile.TemporaryDirectory(prefix="org-console-cdp-") as tmp_dir:
        profile = Path(tmp_dir) / "chrome-profile"
        proc = subprocess.Popen(
            [
                find_chrome_binary(),
                "--headless=new",
                "--no-first-run",
                "--no-proxy-server",
                "--disable-background-networking",
                "--disable-sync",
                "--remote-debugging-address=127.0.0.1",
                f"--remote-debugging-port={port}",
                f"--user-data-dir={profile}",
                "about:blank",
            ],
            env=clean_no_proxy_env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        page = None
        try:
            deadline = time.monotonic() + 20
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2) as resp:
                        tabs = json.load(resp)
                except OSError:
                    time.sleep(0.15)
                    continue
                target = next((t for t in tabs if t.get("type") == "page"), None)
                if target:
                    page = CDPClient(target["webSocketDebuggerUrl"])
                    break
                time.sleep(0.15)
            if page is None:
                raise RuntimeError("Headless Chrome CDP failed to start")

            page.navigate(origin.rstrip("/") + "/console")
            page.wait_for("Boolean(document.querySelector('#login') && document.querySelector('#login').onsubmit)")
            js = f"""
            (async () => {{
              const q = s => document.querySelector(s);
              const settled = async () => {{
                for (let i = 0; i < 200 && q('#logout').disabled; i++) {{
                  await new Promise(r => setTimeout(r, 50));
                }}
                if (q('#logout').disabled) throw Error('busy timeout');
                if (q('#notice').classList.contains('error')) throw Error('ui error: ' + q('#notice').textContent);
              }};
              const send = async (sel, fields) => {{
                const form = q(sel);
                if (!form) throw Error('missing form ' + sel);
                for (const [k, v] of Object.entries(fields)) {{
                  const el = form.elements.namedItem(k);
                  if (!el) throw Error('missing field ' + k + ' in ' + sel);
                  el.value = v;
                }}
                form.requestSubmit();
                await settled();
              }};
              const click = async sel => {{
                const el = q(sel);
                if (!el) throw Error('missing element ' + sel);
                el.click();
                await settled();
              }};

              await send('#login', {{ login_handle: {json.dumps(login_handle)}, password: {json.dumps(password)} }});
              const summary = {{ identity: q('#identity').textContent, tabs: Array.from(document.querySelectorAll('nav button')).map(b => b.dataset.tab) }};
              if (!{json.dumps(allow_mutation)}) {{
                await click('#logout');
                return {{ ok: true, summary }};
              }}

              // 1. Policy & License tab
              await click('[data-tab=policy]');
              if (!q('#offline-policy') || !q('#license-renew')) throw Error('policy forms missing');
              await send('#offline-policy', {{ offline_allowed: 'true', offline_lease_ttl_hours: '48' }});
              if (!q('#rows').textContent.includes('48 小时')) throw Error('offline policy not updated in UI');
              const renewJson = {json.dumps(renew_license_json)};
              if (renewJson) {{
                await send('#license-renew', {{ signed_license: renewJson }});
                if (!q('#rows').textContent.includes('lic_ui_renewed')) throw Error('license renew not reflected in UI');
              }}

              // 2. Multi-Asset Inventory tab
              await click('[data-tab=projects]');
              await send('#asset-form', {{ asset_type: 'project', display_name: 'UI Project Alpha' }});
              await send('#asset-form', {{ asset_type: 'application', display_name: 'UI App ERP' }});
              await send('#asset-form', {{ asset_type: 'host_server', display_name: 'UI Host 1' }});
              const hostRow = Array.from(document.querySelectorAll('#rows tbody tr')).find(r => r.textContent.includes('UI Host 1'));
              const hostId = hostRow.cells[2].textContent.trim();
              await send('#asset-form', {{ asset_type: 'deployment', display_name: 'UI Deploy 1', host_id: hostId, metadata_note: '{{"env":"staging"}}' }});
              for (const expected of ['UI Project Alpha', 'UI App ERP', 'UI Host 1', 'UI Deploy 1']) {{
                if (!q('#rows').textContent.includes(expected)) throw Error('missing asset ' + expected);
              }}

              // 3. Departments + Members (invite + direct create + reset password + invitations list)
              await click('[data-tab=departments]');
              await send('#department', {{ name: 'UI Eng Dept' }});
              await click('[data-tab=members]');
              const viewerHandle = 'ui-viewer-' + Date.now();
              const viewerPass = 'ViewerPass#2026';
              await send('#invite', {{ login_handle: viewerHandle, display_name: 'UI Viewer', role: 'viewer' }});
              const invCode = q('#result p').textContent.match(/oinv_[a-f0-9]+/)?.[0];
              if (!invCode) throw Error('invite code missing');
              q('#result button').click();
              if (!q('#invitations-table').textContent.includes(viewerHandle)) throw Error('invitation not visible');
              if (q('#invitations-table').textContent.includes(invCode)) throw Error('raw invite code leaked in table');

              const directHandle = 'ui-direct-' + Date.now();
              await send('#create-member', {{ login_handle: directHandle, display_name: 'UI Direct Dev', password: 'InitPass#2026', role: 'developer' }});
              const directRow = () => Array.from(document.querySelectorAll('#rows tbody tr')).find(r => r.textContent.includes('UI Direct Dev'));
              directRow().querySelector('[data-action=reset-password]').click();
              if (!q('#password-dialog').open) throw Error('password dialog did not open');
              await send('#password-form', {{ new_password: 'ResetPass#2026' }});

              // 4. Templates (author + approve + export public bundle)
              await click('[data-tab=templates]');
              await send('#template-form', {{ name: 'UI Private Stack', resource_kind: 'app_recipe', version: '1.0.0', summary: 'UI test template' }});
              const tplRow = () => Array.from(document.querySelectorAll('#rows tbody tr')).find(r => r.textContent.includes('UI Private Stack'));
              tplRow().querySelector('button').click();
              await settled();
              tplRow().querySelector('button').click();
              await settled();
              if (!q('#result p').textContent.includes('sanitized_no_private_secrets')) throw Error('public bundle missing');
              q('#result button').click();

              // 5. Logout, accept invite as viewer, verify RBAC fail-closed
              await click('#logout');
              await send('#accept', {{ invite_code: invCode, password: viewerPass }});
              await send('#login', {{ login_handle: viewerHandle, password: viewerPass }});
              if (!q('[data-tab=projects]') || q('[data-tab=members]') || q('[data-tab=policy]') || q('#actions form')) {{
                throw Error('viewer RBAC UI check failed');
              }}
              for (const forbidden of ['UI App ERP', 'UI Host 1', 'UI Deploy 1', 'UI Private Stack']) {{
                if (q('#rows').textContent.includes(forbidden)) throw Error('viewer saw privileged asset ' + forbidden);
              }}
              await click('#logout');

              // 6. Verify direct member can login with reset password, then login as owner & revoke + backup + audit
              await send('#login', {{ login_handle: directHandle, password: 'ResetPass#2026' }});
              await click('#logout');
              await send('#login', {{ login_handle: {json.dumps(login_handle)}, password: {json.dumps(password)} }});
              await click('[data-tab=members]');
              window.prompt = () => 'UI revocation check';
              directRow().querySelector('.danger').click();
              await settled();
              if (!q('#rows').textContent.includes('pending_delivery') || !q('#rows').textContent.includes('移交批次: 0')) {{
                throw Error('revocation progress display failed');
              }}
              await click('[data-tab=backups]');
              await send('#backup', {{ note: 'UI backup' }});
              window.confirm = () => true;
              await click('#rows tbody button');
              if (!q('#result p').textContent.includes('restore-')) throw Error('isolated restore failed');
              q('#result button').click();
              await click('[data-tab=audit-logs]');
              if (!q('#rows').textContent.includes('member.reset_password')) throw Error('audit missing reset_password');
              await click('#logout');
              if (q('#rows').textContent || localStorage.length || sessionStorage.length) throw Error('session not cleared');
              return {{ ok: true, summary }};
            }})()
            """
            result = page.eval_js(js, timeout=90)
            assert result and result.get("ok") is True, f"Console UI failed: {result}"
            assert not page.uncaught_js_errors, f"Uncaught JS errors: {page.uncaught_js_errors}"
            return result
        finally:
            try:
                if page is not None:
                    page.close()
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


def spawn_local_and_test(bin_path: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="org-console-local-") as tmp_str:
        tmp_dir = Path(tmp_str)
        data_dir = tmp_dir / "org-data"
        data_dir.mkdir(parents=True, exist_ok=True)
        priv_pem, pub_b64 = generate_ed25519_keypair_b64(tmp_dir)
        inst_id = "oinst_ui_local"
        org_id = "org_ui_local"
        bootstrap_tok = secrets.token_hex(24)
        lic_initial = sign_org_license(
            priv_pem, pub_b64, "lic_ui_1", "ord_ui_1", inst_id, org_id,
            "2025-01-01T00:00:00Z", "2029-01-01T00:00:00Z",
        )
        lic_renewed = sign_org_license(
            priv_pem, pub_b64, "lic_ui_renewed", "ord_ui_2", inst_id, org_id,
            "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z",
        )
        port = pick_free_port()
        env = clean_no_proxy_env()
        env["WPMMCC_ORG_LISTEN"] = f"127.0.0.1:{port}"
        env["WPMMCC_ORG_DATA_DIR"] = str(data_dir)
        env["WPMMCC_ORG_INSTANCE_ID"] = inst_id
        env["WPMMCC_ORG_LICENSE_PUBKEY_B64"] = pub_b64
        env["WPMMCC_ORG_BOOTSTRAP_TOKEN"] = bootstrap_tok
        proc = subprocess.Popen([bin_path], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            origin = f"http://127.0.0.1:{port}"
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                try:
                    with urllib.request.urlopen(origin + "/health", timeout=2) as r:
                        if r.status == 200:
                            break
                except OSError:
                    time.sleep(0.15)
            else:
                raise RuntimeError("Local org-server failed to start")

            boot_req = urllib.request.Request(
                origin + "/v1/org/bootstrap",
                data=json.dumps({
                    "organization_name": "Local UI Test Org",
                    "organization_id": org_id,
                    "first_admin_login": "owner@ui.local",
                    "first_admin_password": "OwnerPassword#2026",
                    "first_admin_display_name": "UI Owner",
                    "signed_license": lic_initial,
                }).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "x-org-bootstrap-token": bootstrap_tok,
                },
                method="POST",
            )
            with urllib.request.urlopen(boot_req, timeout=5) as resp:
                assert resp.status == 200
            return run_browser_exercise(
                origin,
                "owner@ui.local",
                "OwnerPassword#2026",
                allow_mutation=True,
                renew_license_json=json.dumps(lic_renewed),
            )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spawn-local", action="store_true", help="Spawn local wpmmcc-org-server binary and run full CDP UI test")
    parser.add_argument("--bin", default="/tmp/wpmmcc-target-c/debug/wpmmcc-org-server", help="Path to wpmmcc-org-server binary")
    parser.add_argument("--origin", help="Base URL of running org-server")
    parser.add_argument("--login", help="Owner login handle")
    parser.add_argument("--password", help="Owner password")
    parser.add_argument("--read-only-probe", action="store_true", help="Only verify login & tabs without mutating")
    args = parser.parse_args()
    if args.spawn_local:
        out = spawn_local_and_test(args.bin)
    else:
        if not args.origin or not args.login or not args.password:
            parser.error("--origin, --login, and --password are required unless --spawn-local is set")
        out = run_browser_exercise(args.origin, args.login, args.password, allow_mutation=not args.read_only_probe)
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
