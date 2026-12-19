#!/usr/bin/env python3
"""
Real Headless Chrome CDP UI acceptance test for `apps/org-console` + `apps/org-server`.
Covers Phase 3 Batch 3 Track 3B:
- U15: Role-Based First-Time Setup Wizard (`#setup`: Step 1 node identity -> Step 2 license activate -> Step 3 bootstrap)
- U15: `#hash` deep-link routing (`#audit`, `#license`, `#backups`, preserved across login & `hashchange`)
- O01: Pure Node Licensing UI (`node_only`, no official seat cap, optional local Owner soft cap)
- O03: 4-Column Member Asset Grant Editor (role defaults, extra/denied actions, asset scope search + per-project export, preview/diff/reason/policy_version + read-back verification) + Pause/Resume vs Permanent Revocation
- T02/T03/T06/T07/T09: Two-step UTF-8 Chinese streaming upload, empty audience guard, revision-locked review preserving audience, verified SHA-256 download, zero public-submission UI
- D06: Honest split between SQLite Database Snapshots vs Complete DR Restore Sets (`/v1/org/backups/restore-sets`)
- F08: Server-side audit filters + cursor `"加载更多"` pagination
"""

from __future__ import annotations

import argparse
import base64
import hashlib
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
    home = str(Path.home())
    candidates = [
        os.environ.get("CHROME_BIN", ""),
        os.environ.get("WPMMCC_CHROME_BIN", ""),
        f"{home}/Library/Caches/ms-playwright/chromium-1243/chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        f"{home}/Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-x64/chrome-headless-shell",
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

    def eval_js(self, expr: str, timeout: float = 90.0):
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
    organization_id: str | None,
    issued_at: str,
    expires_at: str,
) -> dict:
    payload = {
        "schema_version": 2,
        "license_id": license_id,
        "order_id": order_id,
        "org_instance_id": org_instance_id,
        "organization_id": organization_id,
        "plan_sku": "org_node_annual",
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
    setup_wizard_params: dict | None = None,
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

            # Phase 1: If uninitialized, exercise the Role-Based Setup Wizard (`#setup`) in full!
            if setup_wizard_params:
                page.navigate(origin.rstrip("/") + "/console")
                page.wait_for("Boolean(document.querySelector('#setup-wizard') && !document.querySelector('#setup-wizard').hidden && document.querySelector('#setup-instance-id').textContent !== '—')")
                setup_js = f"""
                (async () => {{
                  const q = s => document.querySelector(s);
                  const settled = async () => {{
                    for (let i = 0; i < 200 && q('#setup-activate-form button[type=submit]').disabled && q('#notice').textContent === '正在处理…'; i++) {{
                      await new Promise(r => setTimeout(r, 50));
                    }}
                    for (let i = 0; i < 200 && q('#notice').textContent === '正在处理…'; i++) {{
                      await new Promise(r => setTimeout(r, 50));
                    }}
                    if (q('#notice').classList.contains('error')) throw Error('setup ui error: ' + q('#notice').textContent);
                  }};
                  const send = async (sel, fields) => {{
                    const form = q(sel);
                    if (!form) throw Error('missing setup form ' + sel);
                    for (const [k, v] of Object.entries(fields)) {{
                      const el = form.elements.namedItem(k);
                      if (!el) throw Error('missing field ' + k + ' in ' + sel);
                      el.value = v;
                    }}
                    form.requestSubmit();
                    await settled();
                  }};

                  const cfg = {json.dumps(setup_wizard_params)};
                  // Step 1 verification
                  if (q('#setup-instance-id').textContent.trim() !== cfg.org_instance_id) {{
                    throw Error('Step 1 instance id mismatch: ' + q('#setup-instance-id').textContent);
                  }}
                  if (!q('#setup-pubkey-fp').textContent.startsWith('SHA256:')) {{
                    throw Error('Step 1 pubkey fingerprint missing: ' + q('#setup-pubkey-fp').textContent);
                  }}
                  if (!q('#setup-safe-url').textContent.endsWith('/console')) {{
                    throw Error('Step 1 safe URL missing');
                  }}

                  // Step 2: Activate node-only license
                  await send('#setup-activate-form', {{
                    bootstrap_token: cfg.bootstrap_token,
                    signed_license: cfg.initial_license_json,
                  }});
                  if (q('#setup-license-result').hidden || !q('#setup-license-result').textContent.includes('lic_ui_1')) {{
                    throw Error('Step 2 activation result not displayed');
                  }}

                  // Step 3: Bootstrap first admin -> wizard closes automatically!
                  await send('#setup-bootstrap-form', {{
                    bootstrap_token: cfg.bootstrap_token,
                    organization_name: cfg.organization_name,
                    organization_id: cfg.organization_id,
                    initial_department_name: '核心研发部',
                    first_admin_login: cfg.login_handle,
                    first_admin_display_name: 'UI Owner',
                    first_admin_password: cfg.password,
                  }});
                  if (!q('#setup-wizard').hidden || q('#entry').hidden) {{
                    throw Error('Setup wizard did not auto-close after bootstrap');
                  }}
                  if (q('#login').elements.login_handle.value !== cfg.login_handle) {{
                    throw Error('Login handle was not pre-filled after bootstrap');
                  }}
                  return {{ ok: true, wizard_completed: true }};
                }})()
                """
                wiz_res = page.eval_js(setup_js, timeout=60)
                assert wiz_res and wiz_res.get("ok") is True, f"Setup wizard failed: {wiz_res}"

            # Phase 2: Navigate directly to `/console#audit` while logged out to test #hash deep-link routing across login!
            page.navigate(origin.rstrip("/") + "/console#audit")
            page.wait_for("Boolean(document.querySelector('#login') && !document.querySelector('#entry').hidden && document.querySelector('#login').onsubmit)")

            js = f"""
            (async () => {{
              const q = s => document.querySelector(s);
              const settled = async (expectError = false) => {{
                for (let i = 0; i < 200 && (q('#logout').disabled || q('#notice').textContent === '正在处理…'); i++) {{
                  await new Promise(r => setTimeout(r, 50));
                }}
                if (q('#logout').disabled) throw Error('busy timeout');
                if (!expectError && q('#notice').classList.contains('error')) {{
                  throw Error('ui error: ' + q('#notice').textContent);
                }}
              }};
              const send = async (sel, fields, expectError = false) => {{
                const form = q(sel);
                if (!form) throw Error('missing form ' + sel);
                for (const [k, v] of Object.entries(fields)) {{
                  const el = form.elements.namedItem(k);
                  if (!el) throw Error('missing field ' + k + ' in ' + sel);
                  el.value = v;
                  el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                }}
                form.requestSubmit();
                await settled(expectError);
              }};
              const click = async sel => {{
                const el = q(sel);
                if (!el) throw Error('missing element ' + sel);
                el.click();
                await settled();
              }};

              // Verify target hash hint before login
              if (!q('#target-hash-hint').textContent.includes('#audit')) {{
                throw Error('missing #audit target hash hint before login');
              }}

              // Login -> must land directly on #audit tab!
              await send('#login', {{ login_handle: {json.dumps(login_handle)}, password: {json.dumps(password)} }});
              const landedTab = document.querySelector('nav button[aria-current=page]')?.dataset.tab;
              if (landedTab !== 'audit-logs' || window.location.hash !== '#audit') {{
                throw Error('hash deep-link across login failed: tab=' + landedTab + ' hash=' + window.location.hash);
              }}
              if (!q('#audit-filter-form') || !q('#audit-logs-table')) {{
                throw Error('audit filter form or table missing');
              }}

              const summary = {{
                identity: q('#identity').textContent,
                landed_hash_tab: landedTab,
                tabs: Array.from(document.querySelectorAll('nav button')).map(b => b.dataset.tab),
              }};
              if (!{json.dumps(allow_mutation)}) {{
                await click('#logout');
                return {{ ok: true, summary }};
              }}

              // Test live hashchange routing to #license -> Policy & License tab with highlighted renew form
              window.location.hash = '#license';
              await new Promise(r => setTimeout(r, 100));
              await settled();
              if (document.querySelector('nav button[aria-current=page]')?.dataset.tab !== 'policy') {{
                throw Error('#license hashchange did not route to policy tab');
              }}
              if (!q('#offline-policy') || !q('#license-renew') || !q('#member-soft-cap-form')) {{
                throw Error('policy/node-license forms missing');
              }}
              if (!q('#rows').textContent.includes('node_only')) {{
                throw Error('O01 node_only mode not displayed');
              }}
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

              // 3. Departments + Members + O03 4-Column Member Asset Grant Editor + Pause/Resume
              await click('[data-tab=departments]');
              await send('#department', {{ name: 'UI Eng Dept' }});
              await click('[data-tab=members]');
              if (!q('#rows').textContent.includes('node_only')) throw Error('O01 pure node badge missing on members tab');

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
              const directRow = () => Array.from(document.querySelectorAll('#members-table tbody tr')).find(r => r.textContent.includes('UI Direct Dev'));

              // Open O03 4-column grant editor on UI Direct Dev
              directRow().querySelector('[data-action=edit-grants]').click();
              await settled();
              const editor = q('#member-grant-editor');
              if (!editor) throw Error('O03 grant editor failed to open');
              for (const col of ['role-defaults', 'action-overrides', 'asset-scope', 'effective-preview']) {{
                if (!editor.querySelector(`[data-col="${{col}}"]`)) throw Error('O03 missing column ' + col);
              }}
              if (!editor.querySelector('[data-col=role-defaults]').textContent.includes('template_author_internal')) {{
                throw Error('Col 1 missing developer template_author_internal callout');
              }}
              // Toggle extra TemplateAuthorInternal & deny ProjectExport
              const extraTpl = editor.querySelector('[data-grant-extra=template_author_internal]');
              const denyExp = editor.querySelector('[data-grant-deny=project_export]');
              if (!extraTpl || !denyExp) throw Error('Col 2 action checkboxes missing');
              extraTpl.click();
              denyExp.click();
              // Search & select project + host + app in Col 3
              const assetSearch = q('#grant-asset-search');
              assetSearch.value = 'UI Project Alpha';
              assetSearch.dispatchEvent(new Event('input', {{ bubbles: true }}));
              const projCb = editor.querySelector('[data-grant-project]');
              if (!projCb) throw Error('Col 3 project checkbox not found after search');
              projCb.click();
              assetSearch.value = '';
              assetSearch.dispatchEvent(new Event('input', {{ bubbles: true }}));
              const localHostCb = editor.querySelector('[data-grant-host=local]');
              if (localHostCb) localHostCb.click();
              // Verify Col 4 diff preview
              const diffText = q('#grant-diff-list').textContent;
              if (!diffText.includes('template_author_internal') || !diffText.includes('project_export')) {{
                throw Error('Col 4 diff preview missing expected changes: ' + diffText);
              }}
              q('#grant-reason-input').value = 'UI O03 verification reason';
              await click('#grant-save-btn');
              if (!q('#notice').textContent.includes('回读验证') || !directRow().textContent.includes('v2')) {{
                throw Error('O03 grant save + read-back verification failed: ' + q('#notice').textContent);
              }}

              // Pause (disable) & Resume (enable) distinction vs Permanent Revocation
              window.confirm = () => true;
              directRow().querySelector('[data-action=disable-member]').click();
              await settled();
              if (!directRow().textContent.includes('已暂停')) throw Error('member disable/pause failed');
              directRow().querySelector('[data-action=enable-member]').click();
              await settled();
              if (!directRow().textContent.includes('活跃')) throw Error('member enable/resume failed');

              // Reset password dialog
              directRow().querySelector('[data-action=reset-password]').click();
              if (!q('#password-dialog').open) throw Error('password dialog did not open');
              await send('#password-form', {{ new_password: 'ResetPass#2026' }});

              // 4. Templates (T09 no public submission + T03 empty audience guard + T06 UTF-8 two-step upload + T02 review + T07 verified download)
              await click('[data-tab=templates]');
              if (q('#rows').textContent.includes('导出公开审核包') || q('#actions').textContent.includes('投稿')) {{
                throw Error('T09 violation: public submission button still present in UI');
              }}

              // Helper: build valid 512-byte-aligned POSIX ustar tar containing SKILL.md
              const buildSimpleTar = (filename, contentStr) => {{
                const enc = new TextEncoder();
                const body = enc.encode(contentStr);
                const hdr = new Uint8Array(512);
                const writeStr = (off, str, max) => {{
                  const b = enc.encode(str);
                  hdr.set(b.subarray(0, max), off);
                }};
                writeStr(0, filename, 100);
                writeStr(100, '0000644\\0', 8);
                writeStr(108, '0000000\\0', 8);
                writeStr(116, '0000000\\0', 8);
                writeStr(124, body.length.toString(8).padStart(11, '0') + '\\0', 12);
                writeStr(136, Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\\0', 12);
                for (let i = 148; i < 156; i++) hdr[i] = 32;
                hdr[156] = 48; // '0' regular file
                writeStr(257, 'ustar\\0', 6);
                writeStr(263, '00', 2);
                let sum = 0;
                for (let i = 0; i < 512; i++) sum += hdr[i];
                writeStr(148, sum.toString(8).padStart(6, '0') + '\\0 ', 8);
                const padLen = (512 - (body.length % 512)) % 512;
                const out = new Uint8Array(512 + body.length + padLen + 1024);
                out.set(hdr, 0);
                out.set(body, 512);
                return out;
              }};

              const tarBytes = buildSimpleTar('SKILL.md', '# 中文内部模板测试\\n仅本组织可用\\n');
              const uploadForm = q('#template-upload-form');
              const dt = new DataTransfer();
              dt.items.add(new File([tarBytes], '中文技能包.tar', {{ type: 'application/x-tar' }}));
              uploadForm.elements.archive.files = dt.files;

              // T03 client-side guard: departments with empty selection MUST fail before hitting server
              await send('#template-upload-form', {{
                name: '中文私有技能包',
                description: '用于验证 UTF-8 两步上传与核验下载',
                resource_kind: 'skill',
                version: '1.0.0',
                visibility_mode: 'departments',
              }}, true);
              if (!q('#notice').classList.contains('error') || !q('#notice').textContent.includes('部门')) {{
                throw Error('T03 client-side empty department guard did not trigger');
              }}

              // Valid two-step UTF-8 Chinese upload
              const dt2 = new DataTransfer();
              dt2.items.add(new File([tarBytes], '中文技能包.tar', {{ type: 'application/x-tar' }}));
              uploadForm.elements.archive.files = dt2.files;
              await send('#template-upload-form', {{
                name: '中文私有技能包',
                description: '用于验证 UTF-8 两步上传与核验下载',
                resource_kind: 'skill',
                version: '1.0.0',
                visibility_mode: 'all_members',
              }});

              const tplRow = () => Array.from(document.querySelectorAll('#templates-table tbody tr')).find(r => r.textContent.includes('中文私有技能包'));
              if (!tplRow()) throw Error('T06 UTF-8 Chinese template not rendered after two-step upload');

              // T02/T03 Revision-locked review modal
              tplRow().querySelector('[data-action=review-template]').click();
              if (!q('#template-review-dialog').open) throw Error('template review dialog did not open');
              if (!q('#template-review-meta').textContent.includes('1.0.0')) throw Error('review dialog missing frozen version');
              await send('#template-review-form', {{ decision: 'approve', visibility_mode: 'keep', review_note: 'LGTM internal only' }});
              if (!tplRow().textContent.includes('approved')) throw Error('template approval not reflected');
              if (tplRow().textContent.includes('导出公开审核包')) throw Error('T09 violation after approval');

              // T07 Real SHA-256 verified download
              tplRow().querySelector('[data-action=download-template]').click();
              await settled();
              if (!q('#notice').textContent.includes('已完成 SHA-256 校验') || !q('#notice').textContent.includes('并触发浏览器下载')) {{
                throw Error('T07 verified download did not confirm SHA-256 + browser download: ' + q('#notice').textContent);
              }}

              // 5. Logout, accept invite as viewer, verify RBAC fail-closed
              await click('#logout');
              await send('#accept', {{ invite_code: invCode, password: viewerPass }});
              await send('#login', {{ login_handle: viewerHandle, password: viewerPass }});
              if (!q('[data-tab=projects]') || q('[data-tab=members]') || q('[data-tab=policy]') || q('#actions form')) {{
                throw Error('viewer RBAC UI check failed');
              }}
              for (const forbidden of ['UI App ERP', 'UI Host 1', 'UI Deploy 1', '中文私有技能包']) {{
                if (q('#rows').textContent.includes(forbidden)) throw Error('viewer saw privileged asset ' + forbidden);
              }}
              await click('#logout');

              // 6. Verify direct member can login with reset password, then login as owner & revoke + D06 backups + F08 audit pagination
              await send('#login', {{ login_handle: directHandle, password: 'ResetPass#2026' }});
              await click('#logout');
              await send('#login', {{ login_handle: {json.dumps(login_handle)}, password: {json.dumps(password)} }});
              await click('[data-tab=members]');
              window.prompt = () => 'UI permanent revocation check';
              directRow().querySelector('[data-action=revoke-member]').click();
              await settled();
              if (!q('#rows').textContent.includes('待送达') || !q('#rows').textContent.includes('移交批次: 0')) {{
                throw Error('revocation progress display failed');
              }}

              // 7. D06 Backups split: DB Snapshot vs Complete DR Restore Set
              window.location.hash = '#backups';
              await new Promise(r => setTimeout(r, 100));
              await settled();
              if (!q('#db-snapshot-section') || !q('#dr-restore-set-section')) {{
                throw Error('D06 backups split sections missing');
              }}
              await send('#backup', {{ note: 'UI sqlite snapshot' }});
              window.confirm = () => true;
              await click('#db-snapshots-table tbody button');
              if (!q('#result p').textContent.includes('restore-')) throw Error('snapshot isolated restore failed');
              q('#result button').click();

              await send('#restore-set-form', {{ note: 'UI complete DR set' }});
              if (!q('#result p').textContent.includes('完整灾备恢复集')) throw Error('DR restore set creation dialog missing');
              q('#result button').click();
              if (!q('#restore-sets-table tbody tr')) throw Error('DR restore set row missing');
              await click('#restore-sets-table tbody button');
              if (!q('#result p').textContent.includes('db_ok=true')) throw Error('DR restore set verification report missing: ' + q('#result p').textContent);
              q('#result button').click();

              // 8. F08 Server-side Audit filter + cursor "加载更多" pagination via #audit hash route!
              window.location.hash = '#audit';
              await new Promise(r => setTimeout(r, 100));
              await settled();
              if (!q('#audit-filter-form')) throw Error('audit filter form missing');
              await send('#audit-filter-form', {{ category: 'all', result: 'all', q: 'member.reset_password', limit: '50' }});
              if (!q('#audit-logs-table').textContent.includes('member.reset_password')) {{
                throw Error('server-side audit q filter missing member.reset_password');
              }}
              // Paginate with limit=10 to verify "加载更多" cursor pagination
              await send('#audit-filter-form', {{ category: 'all', result: 'all', q: '', limit: '10' }});
              const initialRows = document.querySelectorAll('#audit-logs-table tbody tr').length;
              if (initialRows !== 10 || !q('#audit-load-more')) {{
                throw Error('expected 10 rows + load-more button, got rows=' + initialRows);
              }}
              await click('#audit-load-more');
              const expandedRows = document.querySelectorAll('#audit-logs-table tbody tr').length;
              if (expandedRows <= initialRows) {{
                throw Error('audit cursor pagination did not append more rows: ' + expandedRows);
              }}

              await click('#logout');
              if (q('#rows').textContent || localStorage.length || sessionStorage.length) throw Error('session not cleared');
              return {{
                ok: true,
                summary,
                audit_pagination: {{ initialRows, expandedRows }},
                verified_features: ['U15_setup_wizard', 'U15_hash_routing', 'O01_node_only', 'O03_4col_grant_editor', 'T02_T03_T06_T07_T09', 'D06_backups_split', 'F08_audit_cursor_pagination'],
              }};
            }})()
            """
            result = page.eval_js(js, timeout=120)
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
        # Step 2 activation license is bound to instance ID (organization_id = None prior to Step 3 bootstrap)
        lic_initial = sign_org_license(
            priv_pem, pub_b64, "lic_ui_1", "ord_ui_1", inst_id, None,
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

            # Launch browser directly against UNINITIALIZED org-server so U15 Setup Wizard runs end-to-end!
            return run_browser_exercise(
                origin,
                "owner@ui.local",
                "OwnerPassword#2026",
                allow_mutation=True,
                renew_license_json=json.dumps(lic_renewed),
                setup_wizard_params={
                    "org_instance_id": inst_id,
                    "organization_id": org_id,
                    "organization_name": "Local UI Test Org",
                    "bootstrap_token": bootstrap_tok,
                    "initial_license_json": json.dumps(lic_initial),
                    "login_handle": "owner@ui.local",
                    "password": "OwnerPassword#2026",
                },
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
    parser.add_argument("--bin", default="target/debug/wpmmcc-org-server", help="Path to wpmmcc-org-server binary")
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
