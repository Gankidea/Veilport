#!/usr/bin/env python3
"""Headless Chrome loopback verification for local and hosted console flows."""
import base64
import copy
import datetime
import hashlib
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import tarfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from unittest.mock import patch

VPS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(VPS_DIR))

import app
import hosted
import subscription_routes


def synthetic_cli_cipher(directory):
    """Run the real CLI create/verify path using a synthetic, in-memory SSH source."""
    from contextlib import redirect_stdout
    from test_backup_restore_sync import TestBackupRestoreAndMigrationSync
    import backup_offsite
    import disaster_archive

    raw = TestBackupRestoreAndMigrationSync()._build_minimal_archive(omit=("meta/dns-records.json",))
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        entries = {item.name: archive.extractfile(item).read() for item in archive}
    entries["etc/vps-control/usage.json"] = b"{}"
    entries["etc/vps-control/state.json"] = json.dumps({
        "endpoint": "node.example.test", "private_key": "SYNTHETIC_PRIVATE_MARKER",
        "users": [{"id": "synthetic"}], "monitor_enabled": True,
    }).encode()
    binary = bytearray(64)
    binary[:6] = b"\x7fELF\x02\x01"
    binary[18:20] = (62).to_bytes(2, "little")
    entries["usr/local/bin/xray"] = bytes(binary)
    for name in ("app.py", "hosted.py", "remote.py", "web/index.html"):
        entries["opt/vps-control/" + name] = b"synthetic"
    for kind in ("cert", "chain", "fullchain", "privkey"):
        for part in ("live/example.test/" + kind + ".pem", "archive/example.test/" + kind + "1.pem"):
            entries["etc/letsencrypt/" + part] = b"synthetic-cert"
    out = io.BytesIO()
    disaster_archive._write_disaster_archive(out, {k: (lambda v=v: v) for k, v in entries.items()}, {}, "x86_64")
    password = directory / "synthetic-password"
    password.write_bytes(b"synthetic-archive-password\n")
    cipher = directory / "synthetic-cipher"
    host = {"id": "a", "host": "192.0.2.1"}
    argv = ["backup_offsite.py", "create", "--host-id", "a", "--passfile", str(password),
            "--out", str(cipher), "--node-domain", "node.example.test", "--disaster"]
    with patch.object(sys, "argv", argv), patch.object(backup_offsite, "load_host", return_value=host), \
            patch.object(backup_offsite, "ssh_fetch_remote_tar", return_value=out.getvalue()), \
            redirect_stdout(io.StringIO()):
        assert backup_offsite.main() == 0
    argv = ["backup_offsite.py", "verify", str(cipher), "--passfile", str(password),
            "--node-domain", "node.example.test", "--disaster"]
    with patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()):
        assert backup_offsite.main() == 0
    return cipher.read_bytes()


class SimpleCDP:
    def __init__(self, ws_url):
        u = urllib.parse.urlsplit(ws_url)
        host, port = u.hostname, u.port
        path = u.path + ("?" + u.query if u.query else "")
        self.sock = socket.create_connection((host, port), timeout=15)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                self.sock.close()
                raise RuntimeError("Chrome closed the WebSocket handshake")
            buf += chunk
        headers, self.buffer = buf.split(b"\r\n\r\n", 1)
        if b"101 " not in headers.split(b"\r\n", 1)[0]:
            self.sock.close()
            raise RuntimeError("WS handshake failed: " + headers[:200].decode(errors="replace"))
        self.seq = 0
        self.exceptions = []

    def _send_frame(self, text):
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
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

    def _recv_exact(self, n):
        out = bytearray(self.buffer[:n])
        self.buffer = self.buffer[n:]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise RuntimeError("WS closed")
            out.extend(chunk)
        return bytes(out)

    def _recv_frame(self):
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            if b2 & 0x80:
                mask = self._recv_exact(4)
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(self._recv_exact(length)))
            else:
                data = self._recv_exact(length)
            if opcode == 0x8:
                raise RuntimeError("WS close frame")
            if opcode == 0x9:
                # pong
                continue
            if opcode == 0x1:
                return json.loads(data.decode("utf-8"))

    def call(self, method, params=None):
        self.seq += 1
        mid = self.seq
        self._send_frame(json.dumps({"id": mid, "method": method, "params": params or {}}))
        while True:
            msg = self._recv_frame()
            if msg.get("method") == "Runtime.exceptionThrown":
                self.exceptions.append(msg.get("params", {}))
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error: {msg['error']}")
                return msg.get("result", {})

    def eval(self, expr):
        res = self.call("Runtime.evaluate", {
            "expression": expr,
            "awaitPromise": True,
            "returnByValue": True,
        })
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def find_chrome():
    env_bin = os.environ.get("CHROME_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    mac_bin = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    if Path(mac_bin).is_file():
        return mac_bin
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    raise RuntimeError("未找到 Chrome/Chromium 可执行文件，请设置 CHROME_BIN 环境变量")


def start_chrome(user_data_dir):
    chrome_bin = find_chrome()
    proc = subprocess.Popen(
        [
            chrome_bin,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--remote-debugging-port=0",
            f"--user-data-dir={user_data_dir}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    active_port = Path(user_data_dir) / "DevToolsActivePort"
    deadline = time.monotonic() + 15
    try:
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                port, _ = active_port.read_text().splitlines()
                with urllib.request.urlopen(f"http://127.0.0.1:{int(port)}/json/list", timeout=1) as response:
                    targets = json.load(response)
                page_target = next(t for t in targets if t["type"] == "page")
            except (OSError, ValueError, StopIteration):
                time.sleep(0.08)
                continue
            return proc, SimpleCDP(page_target["webSocketDebuggerUrl"])
        raise RuntimeError(f"Headless Chrome did not expose DevTools (exit={proc.poll()})")
    except Exception:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        raise


def wait_until(cdp, js_cond, label, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cdp.eval(f"Boolean({js_cond})"):
            return
        time.sleep(0.08)
    raise AssertionError(f"Timeout waiting for: {label}")


def build_mock_hosts_and_nodes():
    uid1 = "11111111-1111-4111-8111-111111111111"
    uid2 = "22222222-2222-4222-8222-222222222222"
    tok1 = "A" * 43
    tok2 = "B" * 43
    site_a_node = {
        "endpoint": "node.example.com",
        "ipv6_endpoint": "v6.example.com",
        "port": 443,
        "sni": "www.microsoft.com",
        "private_key": "PRIV",
        "public_key": "PUB",
        "short_id": "abcd1234",
        "monitor_enabled": True,
        "users": [
            {
                "id": uid1,
                "name": "我的",
                "note": "主力机",
                "enabled": True,
                "monitor": True,
                "subscription_token": tok1,
                "quota_gb": 0,
                "expires_at": None,
                "usage": {"uplink": 1024 * 1024 * 10, "downlink": 1024 * 1024 * 50, "last_seen": int(time.time()), "online": 1, "today_total": 1024 * 1024 * 15, "last_24h_total": 1024 * 1024 * 25, "last_7d_total": 1024 * 1024 * 60},
            },
            {
                "id": uid2,
                "name": "家人 iPad",
                "note": "",
                "enabled": True,
                "monitor": True,
                "subscription_token": tok2,
                "quota_gb": 50,
                "expires_at": None,
                "usage": {"uplink": 1024 * 1024 * 2, "downlink": 1024 * 1024 * 8, "last_seen": int(time.time()), "online": 0, "today_total": 1024 * 1024 * 3, "last_24h_total": 1024 * 1024 * 5, "last_7d_total": 1024 * 1024 * 10},
            },
        ],
    }
    site_a_summary = {
        "all_time": {"uplink": 1024 * 1024 * 12, "downlink": 1024 * 1024 * 58, "total": 1024 * 1024 * 70},
        "today": {"uplink": 1024 * 1024 * 3, "downlink": 1024 * 1024 * 15, "total": 1024 * 1024 * 18},
        "last_24h": {"uplink": 1024 * 1024 * 5, "downlink": 1024 * 1024 * 25, "total": 1024 * 1024 * 30},
        "last_7d": {"uplink": 1024 * 1024 * 12, "downlink": 1024 * 1024 * 58, "total": 1024 * 1024 * 70},
        "online_total": 1,
        "series_24h": [{"key": "2026-12-02 14", "label": "14:00", "uplink": 1024 * 1024 * 5, "downlink": 1024 * 1024 * 25, "total": 1024 * 1024 * 30, "by_user": {uid1: {"uplink": 1024 * 1024 * 4, "downlink": 1024 * 1024 * 21, "total": 1024 * 1024 * 25}, uid2: {"uplink": 1024 * 1024 * 1, "downlink": 1024 * 1024 * 4, "total": 1024 * 1024 * 5}}}],
        "series_14d": [{"key": "2026-12-02", "label": "12-02", "uplink": 1024 * 1024 * 3, "downlink": 1024 * 1024 * 15, "total": 1024 * 1024 * 18, "by_user": {uid1: {"uplink": 1024 * 1024 * 2, "downlink": 1024 * 1024 * 13, "total": 1024 * 1024 * 15}, uid2: {"uplink": 1024 * 1024 * 1, "downlink": 1024 * 1024 * 2, "total": 1024 * 1024 * 3}}}],
    }

    site_b_node = {
        "endpoint": "192.0.2.19",
        "port": 443,
        "sni": "www.microsoft.com",
        "private_key": "PRIV2",
        "public_key": "PUB2",
        "short_id": "1234abcd",
        "monitor_enabled": False,
        "users": [
            {
                "id": uid1,
                "name": "我的",
                "note": "",
                "enabled": True,
                "monitor": True,
                "subscription_token": tok1,
                "quota_gb": 0,
                "expires_at": None,
                "usage": {"uplink": 0, "downlink": 0, "last_seen": None, "online": 0, "today_total": 0, "last_24h_total": 0, "last_7d_total": 0},
            }
        ],
    }
    site_b_summary = {
        "all_time": {"uplink": 0, "downlink": 0, "total": 0},
        "today": {"uplink": 0, "downlink": 0, "total": 0},
        "last_24h": {"uplink": 0, "downlink": 0, "total": 0},
        "last_7d": {"uplink": 0, "downlink": 0, "total": 0},
        "online_total": 0,
        "series_24h": [],
        "series_14d": [],
    }
    return uid1, uid2, site_a_node, site_a_summary, site_b_node, site_b_summary


def check_layout(cdp, name):
    width = cdp.eval("innerWidth")
    time.sleep(.22)
    issues = cdp.eval("""(() => {
        const root = document.querySelector('dialog[open]') || document.documentElement;
        const boxes = [root, ...root.querySelectorAll('.usage-chart,.usage-breakdown,.speed-history,.tab-bar,.share-step-card,.share-step-actions,.platform-box,.export-links,.button,.tab-btn,.dialog-form,.sub-primary-cta,.probe-result,.troubleshoot-box,.host-pending,.sub-steps,.sub-alternatives')];
        return boxes.filter(e => e.clientWidth && e.scrollWidth > e.clientWidth + 1)
            .map(e => [e.id || e.className || e.tagName, e.scrollWidth - e.clientWidth]);
    })()""")
    if directory := os.getenv('VPS_SCREENSHOTS'):
        dest = Path(directory)
        dest.mkdir(parents=True, exist_ok=True)
        dialog = cdp.eval("document.querySelector('dialog[open]')?.id")
        offsets = [0]
        if dialog:
            offsets = cdp.eval("""(() => {
                const d = document.querySelector('dialog[open]');
                const pages = Math.ceil(d.scrollHeight / d.clientHeight);
                return Array.from({length: pages}, (_, i) => i * d.clientHeight);
            })()""")
        for offset in offsets:
            if dialog:
                cdp.eval(f"document.getElementById('{dialog}').scrollTop = {offset}")
            data = cdp.call('Page.captureScreenshot', {'captureBeyondViewport': not (dialog or cdp.eval("!!document.querySelector('.host-more[open]')"))})
            suffix = f'-{offset}' if offset else ''
            (dest / f'{width}-{name}{suffix}.png').write_bytes(base64.b64decode(data['data']))
        if dialog:
            cdp.eval(f"document.getElementById('{dialog}').scrollTop = 0")
    assert not issues, (width, name, issues)
    assert not cdp.eval("document.body.innerText.includes('undefined') || document.body.innerText.includes('NaN')"), name


def check_layout_geometry(cdp, label, *, page_kind="console", width=1440):
    """Strict DOM BoundingBox geometry audit for toolbar alignment, wrapping, overlaps, and overflow."""
    report = cdp.eval(f"""(() => {{
        const issues = [];
        const winW = window.innerWidth;
        const pageKind = {json.dumps(page_kind)};
        const isVisible = (el) => {{
            if (!el || el.hidden || el.closest('[hidden]')) return false;
            const st = getComputedStyle(el);
            if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return false;
            const r = el.getBoundingClientRect();
            return r.width > 0.5 && r.height > 0.5;
        }};
        const centerY = (r) => r.top + r.height / 2;
        const textLineCount = (el) => {{
            const tops = [];
            const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
            let node;
            while ((node = walker.nextNode())) {{
                if (!node.nodeValue || !node.nodeValue.trim()) continue;
                const parent = node.parentElement;
                if (!parent || !isVisible(parent)) continue;
                if (parent.closest('select, option, .sr-only')) continue;
                const range = document.createRange();
                range.selectNodeContents(node);
                for (const rect of range.getClientRects()) {{
                    if (rect.width < 1 || rect.height < 1) continue;
                    if (!tops.some(t => Math.abs(t - rect.top) <= 4)) tops.push(rect.top);
                }}
            }}
            return tops.length;
        }};

        // 1. Page-level horizontal overflow
        const overflow = document.documentElement.scrollWidth - winW;
        if (overflow > 1) {{
            issues.push(`page_overflow:${{overflow}}px`);
        }}

        // 2. Segmented & inline controls must NEVER wrap into stacked column layout
        for (const el of document.querySelectorAll('.seg-control, .inline-control')) {{
            if (!isVisible(el)) continue;
            const st = getComputedStyle(el);
            if (st.flexDirection !== 'row') {{
                issues.push(`control_not_row:${{el.className}}(${{st.flexDirection}})`);
            }}
            const lbl = el.querySelector('.seg-control-label, .control-label');
            const ctrl = el.querySelector('.seg-group, select');
            if (lbl && ctrl && isVisible(lbl) && isVisible(ctrl)) {{
                const lr = lbl.getBoundingClientRect();
                const sr = ctrl.getBoundingClientRect();
                if (Math.abs(centerY(lr) - centerY(sr)) > 3.5) {{
                    issues.push(`label_ctrl_misalign:${{el.className}}(dy=${{(centerY(lr)-centerY(sr)).toFixed(1)}})`);
                }}
                if (sr.left < lr.right - 1) {{
                    issues.push(`label_ctrl_stacked:${{el.className}}(lblR=${{lr.right.toFixed(1)}},ctrlL=${{sr.left.toFixed(1)}})`);
                }}
                if (textLineCount(lbl) > 1) {{
                    issues.push(`label_wrapped:${{lbl.textContent.trim()}}`);
                }}
            }} else if (ctrl && isVisible(ctrl)) {{
                if (textLineCount(el) > 1) {{
                    issues.push(`inline_control_text_wrapped:${{el.textContent.trim().slice(0,20)}}`);
                }}
                const er = el.getBoundingClientRect();
                const sr = ctrl.getBoundingClientRect();
                if (er.height > sr.height + 6) {{
                    issues.push(`inline_control_stacked:${{el.textContent.trim().slice(0,20)}}(eh=${{er.height.toFixed(1)}},sh=${{sr.height.toFixed(1)}})`);
                }}
            }}
        }}

        // 3. Console toolbar & page-title-actions alignment, capsule consistency, and full server name visibility
        if (pageKind === 'console') {{
            const tb = document.querySelector('.toolbar');
            const tbActs = document.querySelector('.toolbar-actions');
            if (tb && tbActs && isVisible(tbActs)) {{
                const themeChip = tbActs.querySelector('.theme-switcher');
                const hostChip = tbActs.querySelector('.site-host-label');
                const logoutBtn = tbActs.querySelector('#logout');
                if (themeChip && isVisible(themeChip)) {{
                    const opts = [...themeChip.querySelectorAll('.theme-opt')].filter(isVisible);
                    if (opts.length !== 3) issues.push(`theme_switcher_opt_count:${{opts.length}}`);
                    const activeCount = opts.filter(b => b.getAttribute('aria-pressed') === 'true').length;
                    if (activeCount !== 1) issues.push(`theme_switcher_active_count:${{activeCount}}`);
                }}
                const capsuleItems = [themeChip, hostChip].filter(el => el && isVisible(el));
                for (const chip of capsuleItems) {{
                    const cr = chip.getBoundingClientRect();
                    const br = parseFloat(getComputedStyle(chip).borderTopLeftRadius) || 0;
                    const minCapsuleRadius = Math.max(16, cr.height / 2 - 2);
                    if (br < minCapsuleRadius) {{
                        issues.push(`toolbar_not_capsule:${{chip.className}}(r=${{br.toFixed(1)}},h=${{cr.height.toFixed(1)}})`);
                    }}
                    if (chip.scrollWidth > chip.clientWidth + 1) {{
                        issues.push(`toolbar_chip_overflow:${{chip.className}}(sw=${{chip.scrollWidth}},cw=${{chip.clientWidth}})`);
                    }}
                }}
                if (themeChip && hostChip && isVisible(themeChip) && isVisible(hostChip)) {{
                    const tr = themeChip.getBoundingClientRect();
                    const hr = hostChip.getBoundingClientRect();
                    const dh = Math.abs(tr.height - hr.height);
                    const dy = Math.abs(centerY(tr) - centerY(hr));
                    if (dh > 2.0) issues.push(`toolbar_capsule_height_mismatch:dh=${{dh.toFixed(1)}}(theme=${{tr.height.toFixed(1)}},host=${{hr.height.toFixed(1)}})`);
                    if (dy > 3.0) issues.push(`toolbar_capsule_center_misalign:dy=${{dy.toFixed(1)}}`);
                }}
                const items = [themeChip, hostChip, logoutBtn].filter(el => el && isVisible(el));
                if (items.length >= 2) {{
                    const rects = items.map(el => ({{el, r: el.getBoundingClientRect()}}));
                    const cys = rects.map(x => centerY(x.r));
                    const hs = rects.map(x => x.r.height);
                    const dy = Math.max(...cys) - Math.min(...cys);
                    const dh = Math.max(...hs) - Math.min(...hs);
                    if (dy > 3.0) issues.push(`toolbar_row_misalign:dy=${{dy.toFixed(1)}}`);
                    if (dh > 2.5) issues.push(`toolbar_height_mismatch:dh=${{dh.toFixed(1)}}`);
                }}
                if (hostChip && isVisible(hostChip)) {{
                    const nameEl = hostChip.querySelector('#site-server-name');
                    if (nameEl && isVisible(nameEl)) {{
                        const fullName = nameEl.textContent.trim();
                        if (fullName && fullName !== '—') {{
                            if (!nameEl.title || !nameEl.title.includes(fullName)) {{
                                issues.push(`site_server_missing_title:${{fullName}}`);
                            }}
                            if (!hostChip.title || !hostChip.title.includes(fullName)) {{
                                issues.push(`site_host_chip_missing_title:${{fullName}}`);
                            }}
                        }}
                        if (winW >= 1024) {{
                            const truncPx = nameEl.scrollWidth - nameEl.clientWidth;
                            if (truncPx > 1) {{
                                issues.push(`site_server_truncated:${{fullName}}(sw=${{nameEl.scrollWidth}},cw=${{nameEl.clientWidth}})`);
                            }}
                            const range = document.createRange();
                            range.selectNodeContents(nameEl);
                            const textW = range.getBoundingClientRect().width;
                            if (textW > nameEl.clientWidth + 1.5) {{
                                issues.push(`site_server_text_clipped:${{fullName}}(textW=${{textW.toFixed(1)}},cw=${{nameEl.clientWidth}})`);
                            }}
                        }}
                    }}
                }}
                if (winW >= 1024) {{
                    const tbRect = tb.getBoundingClientRect();
                    if (tbRect.height > 76) issues.push(`toolbar_wrapped:h=${{tbRect.height.toFixed(1)}}`);
                }}
            }}
            const pt = document.querySelector('.page-title');
            const ptActs = document.querySelector('.page-title-actions');
            if (pt && ptActs && isVisible(ptActs)) {{
                const h1 = pt.querySelector('h1');
                if (winW >= 1024 && h1 && isVisible(h1)) {{
                    const hr = h1.getBoundingClientRect();
                    const ar = ptActs.getBoundingClientRect();
                    if (ar.top >= hr.bottom - 1) {{
                        issues.push(`page_title_wrapped:h1B=${{hr.bottom.toFixed(1)}},actsT=${{ar.top.toFixed(1)}}`);
                    }}
                }}
                const items = [...ptActs.querySelectorAll('.seg-group, :scope > button, select')].filter(isVisible);
                if (items.length >= 2) {{
                    const rects = items.map(el => ({{el, r: el.getBoundingClientRect()}}));
                    const cys = rects.map(x => centerY(x.r));
                    const hs = rects.map(x => x.r.height);
                    const dy = Math.max(...cys) - Math.min(...cys);
                    const dh = Math.max(...hs) - Math.min(...hs);
                    if (winW >= 640 && dy > 3.5) issues.push(`page_title_actions_misalign:dy=${{dy.toFixed(1)}}`);
                    if (dh > 3.5) issues.push(`page_title_actions_height_mismatch:dh=${{dh.toFixed(1)}}`);
                }}
            }}
            // Auto-refresh status element takes 0 height when empty
            const autoSt = document.getElementById('overview-auto-status');
            if (autoSt && !autoSt.textContent.trim()) {{
                const r = autoSt.getBoundingClientRect();
                if (r.height > 0.5) issues.push(`empty_auto_status_occupies_height:${{r.height.toFixed(1)}}`);
            }}
            // Row control height/alignment checks in sub-toolbars (usage-date-bar, alert-sim-controls, sni-add-row, speed-actions, disaster-form-grid)
            const rowChecks = [
                ['.usage-date-bar', 'select, input[type="date"], .seg-group, #usage-export-csv', 1024],
                ['.alert-sim-controls', 'select, button', 640],
                ['.sni-add-row', 'input, button', 640],
                ['.speed-actions', '.speed-stack-select, a.button, button.button', 640],
            ];
            for (const [containerSel, childSel, minW] of rowChecks) {{
                if (winW < minW) continue;
                for (const box of document.querySelectorAll(containerSel)) {{
                    if (!isVisible(box)) continue;
                    const kids = [...box.querySelectorAll(childSel)].filter(isVisible);
                    if (kids.length >= 2) {{
                        const rects = kids.map(el => el.getBoundingClientRect());
                        const hs = rects.map(r => r.height);
                        if (Math.max(...hs) - Math.min(...hs) > 3.5) {{
                            issues.push(`row_height_mismatch:${{containerSel}}(hs=${{hs.map(v=>v.toFixed(1)).join(',')}})`);
                        }}
                        // Group by visual row (within 12px centerY) and enforce strict alignment per row
                        const rows = [];
                        for (const r of rects) {{
                            const cy = centerY(r);
                            const row = rows.find(g => Math.abs(g[0] - cy) <= 12);
                            if (row) row.push(cy);
                            else rows.push([cy]);
                        }}
                        for (const row of rows) {{
                            if (row.length >= 2 && (Math.max(...row) - Math.min(...row)) > 3.5) {{
                                issues.push(`row_center_misalign:${{containerSel}}(dy=${{(Math.max(...row)-Math.min(...row)).toFixed(1)}})`);
                            }}
                        }}
                    }}
                }}
            }}
            // Verify speed-stack-select preserves dropdown arrow background-image
            const speedSel = document.querySelector('.speed-stack-select');
            if (speedSel && isVisible(speedSel)) {{
                const bgImg = getComputedStyle(speedSel).backgroundImage;
                if (!bgImg || bgImg === 'none') {{
                    issues.push('speed_stack_select_missing_arrow');
                }}
            }}
            // Disaster form grids: inputs & submit buttons share baseline height when on desktop
            for (const grid of document.querySelectorAll('.disaster-form-grid')) {{
                if (!isVisible(grid)) continue;
                const controls = [...grid.querySelectorAll('input:not([type="hidden"]), .disaster-form-actions .button')].filter(isVisible);
                if (controls.length >= 2 && winW >= 640) {{
                    const hs = controls.map(el => el.getBoundingClientRect().height);
                    if (Math.max(...hs) - Math.min(...hs) > 4.5) {{
                        issues.push(`disaster_grid_height_mismatch(hs=${{hs.map(v=>v.toFixed(1)).join(',')}})`);
                    }}
                }}
            }}
            // Mobile iOS Safari auto-zoom guard: interactive selects & date inputs must compute >= 16px at <= 639px
            if (winW <= 639) {{
                for (const el of document.querySelectorAll('select, input[type="date"]')) {{
                    if (!isVisible(el)) continue;
                    const fs = parseFloat(getComputedStyle(el).fontSize) || 0;
                    if (fs < 15.9) {{
                        issues.push(`mobile_zoom_risk:${{el.id || el.name || el.getAttribute('aria-label') || el.className}}(fontSize=${{fs.toFixed(1)}}px)`);
                    }}
                }}
            }}
        }}

        // 4. Entry header alignment & capsule theme switcher on login / sub pages, and site-header alignment on home page
        if (pageKind === 'login' || pageKind === 'sub') {{
            const acts = document.querySelector('.entry-header-actions');
            if (acts && isVisible(acts)) {{
                const themeChip = acts.querySelector('.theme-switcher');
                if (themeChip && isVisible(themeChip)) {{
                    const cr = themeChip.getBoundingClientRect();
                    const br = parseFloat(getComputedStyle(themeChip).borderTopLeftRadius) || 0;
                    const minCapsuleRadius = Math.max(16, cr.height / 2 - 2);
                    if (br < minCapsuleRadius) {{
                        issues.push(`entry_theme_not_capsule:r=${{br.toFixed(1)}},h=${{cr.height.toFixed(1)}}`);
                    }}
                    const opts = [...themeChip.querySelectorAll('.theme-opt')].filter(isVisible);
                    if (opts.length !== 3) issues.push(`entry_theme_opt_count:${{opts.length}}`);
                }}
                const items = [...acts.querySelectorAll('.theme-switcher, .entry-link, .pill')].filter(isVisible);
                if (items.length >= 2) {{
                    const rects = items.map(el => el.getBoundingClientRect());
                    const cys = rects.map(r => centerY(r));
                    const hs = rects.map(r => r.height);
                    const dy = Math.max(...cys) - Math.min(...cys);
                    const dh = Math.max(...hs) - Math.min(...hs);
                    if (dy > 3.5) issues.push(`entry_header_misalign:dy=${{dy.toFixed(1)}}`);
                    if (dh > 2.0) issues.push(`entry_header_height_mismatch:dh=${{dh.toFixed(1)}}(hs=${{hs.map(v=>v.toFixed(1)).join(',')}})`);
                }}
            }}
        }}
        if (pageKind === 'home') {{
            const hdr = document.querySelector('.site-header-inner');
            if (hdr && isVisible(hdr)) {{
                const brand = hdr.querySelector('.brand');
                const navItems = [...hdr.querySelectorAll('.site-nav > a, .site-nav > button')].filter(isVisible);
                const all = [brand, ...navItems].filter(el => el && isVisible(el));
                if (all.length >= 2) {{
                    const cys = all.map(el => centerY(el.getBoundingClientRect()));
                    const dy = Math.max(...cys) - Math.min(...cys);
                    if (dy > 4.0) issues.push(`home_header_misalign:dy=${{dy.toFixed(1)}}`);
                }}
            }}
        }}

        // 5. Short single-line controls & tabs must not unexpectedly wrap onto 2 lines (real Range line count)
        const singleLineSelectors = [
            '.toolbar button', '.page-title-actions button',
            '.page-title-actions .seg-control-label', '.usage-date-bar .seg-control-label',
            '.settings-tab', '.seg-btn', '.pill',
            '.entry-header-actions .entry-link', '.usage-date-bar #usage-export-csv',
            '.alert-sim-controls .button', '.sni-add-row .button', '.nav-item',
            '.console-link', '.filter-tab',
        ];
        for (const sel of singleLineSelectors) {{
            for (const el of document.querySelectorAll(sel)) {{
                if (!isVisible(el)) continue;
                const lines = textLineCount(el);
                if (lines > 1) {{
                    issues.push(`control_text_wrapped:${{sel}}:${{el.textContent.trim().slice(0,24)}}(lines=${{lines}})`);
                }}
            }}
        }}

        // 6. Sibling interactive elements must never overlap
        const groupSelectors = [
            '.toolbar-actions', '.page-title-actions', '.usage-controls', '.usage-date-bar',
            '.speed-actions', '.diag-actions', '.settings-tabs-bar', '.form-footer-actions',
            '.disaster-form-grid', '.disaster-form-actions', '.disaster-restore-panel',
            '.alert-sim-controls', '.sni-add-row', '.home-link-row', '.entry-header-actions',
            '.site-nav', '.filter-bar',
        ];
        for (const gs of groupSelectors) {{
            for (const grp of document.querySelectorAll(gs)) {{
                if (!isVisible(grp)) continue;
                const kids = [...grp.querySelectorAll('button, a, select, input')].filter(isVisible);
                for (let i = 0; i < kids.length; i++) {{
                    const r1 = kids[i].getBoundingClientRect();
                    for (let j = i + 1; j < kids.length; j++) {{
                        if (kids[i].contains(kids[j]) || kids[j].contains(kids[i])) continue;
                        const r2 = kids[j].getBoundingClientRect();
                        const ovW = Math.min(r1.right, r2.right) - Math.max(r1.left, r2.left);
                        const ovH = Math.min(r1.bottom, r2.bottom) - Math.max(r1.top, r2.top);
                        if (ovW > 1.5 && ovH > 1.5) {{
                            issues.push(`sibling_overlap:${{gs}}(${{kids[i].id||kids[i].tagName}} vs ${{kids[j].id||kids[j].tagName}}:${{ovW.toFixed(1)}}x${{ovH.toFixed(1)}})`);
                        }}
                    }}
                }}
            }}
        }}

        return issues;
    }})()""")
    assert not report, f"Layout geometry failed ({label} @ {width}px): {report}"


def check_retirement_menu(cdp, name, button):
    for width, height in ((320, 568), (390, 800), (1440, 620), (1440, 800)):
        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 640})
        cdp.eval(f"""(() => {{
            const menu = [...document.querySelectorAll('.host-more')].find(m => m.textContent.includes('{button}'));
            menu.scrollIntoView({{block: 'center', behavior: 'instant'}});
            if (innerHeight === 568) scrollBy(0, 120);
            menu.querySelector('summary').click();
        }})()""")
        check_layout(cdp, name + ('-short' if height == 620 else ''))
        bounds = cdp.eval("""(() => {
            const menu = document.querySelector('.host-more[open]');
            const rect = menu.querySelector('div').getBoundingClientRect();
            const toolbar = document.querySelector('.toolbar').getBoundingClientRect();
            const nav = document.querySelector('.sidebar nav').getBoundingClientRect();
            const bottom = innerWidth < 640 ? nav.top : innerHeight;
            const hit = document.elementFromPoint(rect.left + 12, rect.bottom - 12);
            const visible = menu.contains(hit) && rect.top >= toolbar.bottom && rect.bottom <= bottom;
            menu.open = false;
            return [rect.left, rect.right, rect.top, rect.bottom, visible];
        })()""")
        assert bounds[0] >= 0 and bounds[1] <= width and bounds[-1], (name, width, bounds)


def check_theme_focus_ring(cdp, label):
    """Verify real keyboard :focus-visible outline consistency (2px / 1px) on .theme-switcher across pages."""
    cdp.eval("document.querySelector('[data-theme-switcher] [data-theme-value=\"light\"]').focus()")
    cdp.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": "ArrowRight", "code": "ArrowRight", "windowsVirtualKeyCode": 39})
    cdp.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": "ArrowRight", "code": "ArrowRight", "windowsVirtualKeyCode": 39})
    ring = cdp.eval("""(() => {
        const el = document.activeElement;
        const st = el ? getComputedStyle(el) : null;
        return {
            val: el?.dataset?.themeValue || '',
            focusVisible: Boolean(el && el.matches(':focus-visible')),
            outlineWidth: st?.outlineWidth || '',
            outlineOffset: st?.outlineOffset || '',
        };
    })()""")
    # Restore system theme cleanly
    cdp.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": "ArrowRight", "code": "ArrowRight", "windowsVirtualKeyCode": 39})
    cdp.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": "ArrowRight", "code": "ArrowRight", "windowsVirtualKeyCode": 39})
    cdp.eval("document.activeElement?.blur?.()")
    assert ring == {
        "val": "dark",
        "focusVisible": True,
        "outlineWidth": "2px",
        "outlineOffset": "1px",
    }, f"theme focus ring mismatch ({label}): {ring}"


def check_theme_contrast(cdp, checks, label):
    """Verify real computed WCAG 2.1 luminance contrast ratios in both light and dark modes."""
    for mode in ("light", "dark"):
        cdp.eval(f"""(() => {{
            document.documentElement.dataset.theme = '{mode}';
            void document.documentElement.offsetHeight;
            for (const anim of document.getAnimations()) {{
                try {{ anim.finish(); }} catch {{}}
            }}
        }})()""")
        time.sleep(0.05)
        results = cdp.eval(f"""(() => {{
            const checks = {json.dumps(checks)};
            const parseRGBA = (str) => {{
                const m = String(str || '').match(/rgba?\\((\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?)(?:,\\s*(\\d+(?:\\.\\d+)?))?\\)/);
                if (!m) return [0, 0, 0, 0];
                return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
            }};
            const over = (fg, bg) => {{
                const a = fg[3];
                return [
                    fg[0] * a + bg[0] * (1 - a),
                    fg[1] * a + bg[1] * (1 - a),
                    fg[2] * a + bg[2] * (1 - a),
                    1,
                ];
            }};
            const effectiveBg = (el) => {{
                const layers = [];
                let cur = el;
                while (cur && cur.nodeType === 1) {{
                    const c = parseRGBA(getComputedStyle(cur).backgroundColor);
                    if (c[3] > 0) layers.push(c);
                    if (c[3] >= 0.999) break;
                    cur = cur.parentElement;
                }}
                let acc = document.documentElement.dataset.theme === 'dark' ? [14, 16, 20, 1] : [245, 245, 247, 1];
                for (let i = layers.length - 1; i >= 0; i--) acc = over(layers[i], acc);
                return acc;
            }};
            const lum = ([r, g, b]) => {{
                const lin = (c) => {{
                    const v = c / 255;
                    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
                }};
                return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
            }};
            const ratio = (c1, c2) => {{
                const l1 = lum(c1), l2 = lum(c2);
                return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
            }};
            return checks.map(([selector, minRatio]) => {{
                const el = document.querySelector(selector);
                if (!el) return {{selector, found: false, minRatio}};
                const bg = effectiveBg(el);
                const fgRaw = parseRGBA(getComputedStyle(el).color);
                const fg = over(fgRaw, bg);
                const cr = Number(ratio(fg, bg).toFixed(2));
                return {{selector, found: true, cr, minRatio, fg: fgRaw, bg: bg.map(Math.round)}};
            }});
        }})()""")
        for item in results:
            assert item["found"], f"contrast selector missing ({label}/{mode}): {item}"
            assert item["cr"] >= item["minRatio"], f"WCAG contrast fail ({label}/{mode}): {item}"
    cdp.eval("delete document.documentElement.dataset.theme")


def check_dialogs(cdp):
    for width in (320, 390, 1440):
        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
        cdp.eval("document.querySelector('[data-view=overview]').click()")
        cdp.eval("document.querySelector('#overview-share').click()")
        wait_until(cdp, "document.querySelector('#pick-config-dialog[open]')", "config picker")
        check_layout(cdp, "picker")
        cdp.eval("document.querySelector('.pick-config-item').click()")
        wait_until(cdp, "document.querySelector('#share-dialog[open]')", "import dialog")
        assert cdp.eval("document.querySelectorAll('#share-checklist li').length === 4")
        cdp.eval("Object.defineProperty(navigator, 'clipboard', {configurable: true, value: undefined})")
        for tab in ("ios", "desktop", "vless", "troubleshoot"):
            cdp.eval(f"document.querySelector('[data-share-tab={tab}]').click()")
            assert cdp.eval(f"document.querySelector('[data-share-panel={tab}]').offsetWidth > 0")
            check_layout(cdp, "share-" + tab)
            if tab == "ios":
                cdp.eval("document.querySelector('#copy-wechat-invite').click()")
                assert cdp.eval("document.querySelector('#share-manual-copy').value.includes(document.querySelector('#subscription-url').value)")
                assert cdp.eval("$('share-manual-copy').value.includes('刷新原订阅')")
            if tab == "troubleshoot":
                assert cdp.eval("['8.8.8.8','2606:4700:4700:abcd:ef12:3456:7890:1234'].every(ip => $('share-diag-summary').innerText.includes(ip))")
                cdp.eval("document.querySelector('#copy-troubleshoot').click()")
                assert cdp.eval("Array.from(document.querySelectorAll('#share-checklist li')).every(li => document.querySelector('#share-manual-copy').value.includes(li.textContent))")
                assert cdp.eval("$('share-manual-copy').value.includes('备用地址')")
        cdp.eval("delete navigator.clipboard")
        cdp.eval("document.querySelector('#close-share').click()")
        for view, selector, dialog in (("users", ".user-actions .text-button", "edit-user"),
                                       ("hosts", ".host-more button", "edit-host")):
            cdp.eval(f"document.querySelector('[data-view={view}]').click()")
            if view == "hosts":
                cdp.eval("document.querySelector('.host-more summary').click()")
            cdp.eval(f"[...document.querySelectorAll('{selector}')].find(b => b.textContent === '编辑').click()")
            wait_until(cdp, f"document.querySelector('#{dialog}-dialog[open]')", dialog)
            check_layout(cdp, dialog)
            cdp.eval(f"document.querySelector('#close-{dialog}').click()")


def run_hosted_verification(cdp):
    with tempfile.TemporaryDirectory() as tmp:
        data_dir = Path(tmp)
        uid1, uid2, site_a_node, site_a_summary, site_b_node, site_b_summary = build_mock_hosts_and_nodes()
        hosts = [
            {"id": "site_a", "name": "美国西雅图 5000 Mbps", "host": "192.0.2.18", "port": 2222, "user": "root", "local": True},
            {"id": "site_b", "name": "美国洛杉矶 100 Mbps", "host": "192.0.2.19", "port": 22, "user": "root", "host_key_alias": "dg"},
            {"id": "down-vps", "name": "德国法兰克福 100 Mbps", "host": "8.8.4.4", "port": 22, "user": "root", "host_key_alias": "de"},
        ]
        restore_calls = []
        restore_attempts = []
        status_calls = []
        site_a_node.update(public_ipv4="8.8.8.8", public_ipv6="2606:4700:4700:abcd:ef12:3456:7890:1234")

        def fake_probe(node):
            if node["endpoint"] == site_a_node["endpoint"]:
                raise RuntimeError("simulated failure")
            return {"exit_ip": site_a_node["public_ipv6"], "elapsed_ms": 42}

        def fake_ssh(host, req):
            action = req.get("action")
            hid = host["id"]
            if hid == "down-vps":
                raise RuntimeError("connect timeout")
            if action == "status":
                status_calls.append(hid)
                node = copy.deepcopy(site_a_node if hid == "site_a" else site_b_node)
                summary = copy.deepcopy(site_a_summary if hid == "site_a" else site_b_summary)
                for u in node["users"]:
                    u["has_subscription"] = bool(u.pop("subscription_token", None))
                node.pop("private_key", None)
                infra = {
                    "present": True,
                    "mode": "nginx",
                    "active": True,
                    "docker_active": True,
                    "containers_ok": True,
                    "containers": [
                        {"name": "infra-vaultwarden", "state": "running", "health": "healthy", "ok": True},
                        {"name": "infra-ntfy", "state": "running", "health": "healthy", "ok": True},
                        {"name": "infra-goatcounter", "state": "running", "health": "healthy", "ok": True},
                    ],
                    "backup_timer_active": True,
                    "certbot_timer_active": True,
                    "vault_domain": "vault.example.com",
                    "vault_cert": {"days_left": 68.5, "not_after_utc": "2027-02-28T00:00:00+00:00", "source": "certbot"},
                    "domains": [
                        {"name": "vault", "domain": "vault.example.com", "cert": {"days_left": 68.5, "source": "certbot"}},
                        {"name": "notify", "domain": "notify.example.com", "cert": {"days_left": 88.0, "source": "certbot"}},
                        {"name": "stats", "domain": "stats.example.com", "cert": {"days_left": 88.0, "source": "certbot"}},
                    ],
                } if hid == "site_a" else None
                return {
                    "installed": True,
                    "active": True,
                    "os": "Debian GNU/Linux 13",
                    "uptime_seconds": 86400,
                    "memory_total": 1024 * 1024 * 1024,
                    "memory_used": 256 * 1024 * 1024,
                    "disk_total": 10 * 1024 ** 3,
                    "disk_used": 2 * 1024 ** 3,
                    "load": 0.05,
                    "network": {"congestion_control": "bbr", "can_revert": False},
                    "cert": {"days_left": 75},
                    "infra": infra,
                    "node": node,
                    "usage_summary": summary,
                }
            if action == "set_monitoring":
                enabled = bool(req.get("enabled"))
                target_node = site_a_node if hid == "site_a" else site_b_node
                target_node["monitor_enabled"] = enabled
                node = copy.deepcopy(target_node)
                for u in node["users"]:
                    u["has_subscription"] = bool(u.pop("subscription_token", None))
                node.pop("private_key", None)
                return {
                    "installed": True,
                    "active": True,
                    "os": "Debian GNU/Linux 13",
                    "uptime_seconds": 86400,
                    "memory_total": 1024 * 1024 * 1024,
                    "memory_used": 256 * 1024 * 1024,
                    "disk_total": 10 * 1024 ** 3,
                    "disk_used": 2 * 1024 ** 3,
                    "load": 0.05,
                    "network": {"congestion_control": "bbr", "can_revert": False},
                    "cert": {"days_left": 75},
                    "node": node,
                    "usage_summary": copy.deepcopy(site_a_summary if hid == "site_a" else site_b_summary),
                }
            if action == "measurements":
                return {"measurements": [], "device_measurements": []}
            if action == "backup":
                exported = copy.deepcopy(site_a_node if hid == "site_a" else site_b_node)
                exported["schema"] = 1
                exported["version"] = "v25.10.15"
                exported["name"] = host["name"]
                exported["usage"] = {
                    "users": {uid1: {"uplink": 1024 * 1024 * 10, "downlink": 1024 * 1024 * 50, "last_seen": int(time.time())}},
                    "last_snapshot": {}, "reset_at": int(time.time()) - 3600, "hourly": {}, "daily": {},
                }
                return exported
            if action == "restore":
                restore_attempts.append({"host_id": hid, "length": len(json.dumps(req.get("backup") or {}))})
                if (req.get("backup") or {}).get("synthetic_fail"): raise ValueError("synthetic restore failure")
                restore_calls.append({"host_id": hid, "endpoint": req.get("endpoint"), "has_usage": "usage" in (req.get("backup") or {})})
                target_node = site_a_node if hid == "site_a" else site_b_node
                target_node["endpoint"] = req["endpoint"]
                if (req.get("backup") or {}).get("padding"):
                    target_node["monitor_enabled"] = True
                    target_node["users"][0]["usage"]["uplink"] = 129 * 1024 * 1024
                node = copy.deepcopy(target_node)
                for u in node["users"]:
                    u["has_subscription"] = bool(u.pop("subscription_token", None))
                node.pop("private_key", None)
                return {
                    "installed": True, "active": True, "os": "Debian GNU/Linux 13", "uptime_seconds": 86400,
                    "memory_total": 1024**3, "memory_used": 256 * 1024**2,
                    "disk_total": 10 * 1024**3, "disk_used": 2 * 1024**3,
                    "load": 0.05, "network": {"congestion_control": "bbr", "can_revert": False},
                    "cert": {"days_left": 75}, "node": node,
                    "usage_summary": copy.deepcopy(site_a_summary if hid == "site_a" else site_b_summary),
                }
            if action == "subscription":
                return {"token": next(u["subscription_token"] for u in site_a_node["users"] if u["id"] == req["user_id"])}
            if action == "subscription_config":
                node = copy.deepcopy(site_a_node if hid == "site_a" else site_b_node)
                u = next((x for x in node["users"] if x.get("subscription_token") == req.get("token")), None)
                if not u:
                    raise RuntimeError("not found")
                node["users"] = [u]
                return node
            raise RuntimeError("unhandled mock action: " + str(action))

        # Wrap HostedHandler so loopback HTTP works with trusted headers
        class LoopbackHostedHandler(hosted.HostedHandler):
            def trusted(self):
                return self.client_address[0] == "127.0.0.1"
            def valid_origin(self, origin):
                return origin is None or origin.startswith("http://127.0.0.1:")
            def send(self, status, body, content_type="application/json", extra_headers=None):
                if getattr(self, "set_cookie", None):
                    self.set_cookie = self.set_cookie.replace("; Secure", "")
                return super().send(status, body, content_type, extra_headers=extra_headers)

        with patch.object(app, "DATA", data_dir), \
                patch.object(hosted, "AUTH", data_dir / "admin.json"), \
                patch.object(hosted, "SESSIONS", {}), \
                patch.object(hosted, "ATTEMPTS", {}), \
                patch.object(hosted, "TOTP_ATTEMPTS", {}), \
                patch.object(hosted, "COOKIE", "vps_test_session"), \
                patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}), \
                patch.object(app, "probe", side_effect=fake_probe), \
                patch.object(app, "ssh_run", side_effect=fake_ssh):
            app.save_hosts({"hosts": hosts})
            app.remote.atomic(data_dir / "admin.json", hosted.password_record("InitPass1234"))
            server = app.ThreadingHTTPServer(("127.0.0.1", 0), LoopbackHostedHandler)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                cdp.call("Page.enable")
                cdp.call("Runtime.enable")

                # Check home (/), login (/panel/login), and sub portal (/sub/...) symmetry & interactions
                for width in (1440, 390, 320):
                    cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
                    cdp.call("Page.navigate", {"url": f"{base}/"})
                    wait_until(cdp, "document.querySelector('.entry-hero h1') && document.querySelectorAll('.work-card').length === 5", f"home loaded {width}")
                    assert cdp.eval("document.querySelector('.entry-hero h1').textContent.trim()") == "Veilport"
                    assert cdp.eval("document.querySelector('.console-link').getAttribute('href')") == "/panel/"
                    cdp.eval("document.querySelectorAll('.work-card[data-wait]').forEach(el => delete el.dataset.wait); document.getAnimations().forEach(a => { if (!(a instanceof CSSAnimation)) a.finish(); });")
                    check_layout(cdp, "home")
                    sym_home = cdp.eval("""(() => {
                        const w = window.innerWidth;
                        const rects = ['.site-header-inner', '.hero-inner', '#projects > .container', '.entry-footer'].map(s => document.querySelector(s).getBoundingClientRect());
                        const diffs = rects.map(r => Math.abs(r.left - (w - r.right)));
                        const alignLeft = Math.max(...rects.map(r => r.left)) - Math.min(...rects.map(r => r.left));
                        return {diffs, alignLeft, overflow: document.documentElement.scrollWidth - w};
                    })()""")
                    assert max(sym_home["diffs"]) <= 2 and sym_home["alignLeft"] <= 2 and sym_home["overflow"] <= 1, f"home sym {width}: {sym_home}"
                    # Exercise FLIP filter tabs, WAI-ARIA keyboard nav, rapid-click race safety, and dark theme toggle
                    cdp.eval("document.querySelector('[data-filter=\"public\"]').click()")
                    assert cdp.eval("document.querySelectorAll('.work-card:not([hidden]):not([data-leaving])').length") == 3
                    cdp.eval("document.querySelector('[data-filter=\"private\"]').click()")
                    assert cdp.eval("document.querySelectorAll('.work-card:not([hidden]):not([data-leaving])').length") == 2
                    cdp.eval("document.querySelector('[data-filter=\"all\"]').click()")
                    assert cdp.eval("document.querySelectorAll('.work-card:not([hidden]):not([data-leaving])').length") == 5

                    if width == 1440:
                        # 1) Verify /home-theme.js loaded 200 and zero 404 resources
                        res_check = cdp.eval("""(() => {
                            const entries = performance.getEntriesByType('resource').map(e => ({
                                name: new URL(e.name).pathname,
                                status: e.responseStatus ?? 200
                            }));
                            return entries;
                        })()""")
                        paths_loaded = {e["name"]: e["status"] for e in res_check}
                        assert paths_loaded.get("/home-theme.js") == 200, f"home-theme.js missing: {paths_loaded}"
                        assert all(st in (200, 304) for st in paths_loaded.values()), f"home resource error: {paths_loaded}"

                        # 2) All 4 two-column primary cards wrap cleanly in <= 2 lines with safe clearance from .work-art
                        card_layout_metrics = cdp.eval("""(() => {
                            const out = {};
                            for (const name of ['443 SNI 同口复用', '三端订阅引擎', '加密灾备与演练', '自托管应用栈']) {
                                const card = [...document.querySelectorAll('.work-card')].find(c => c.querySelector('h3')?.textContent.trim() === name);
                                const p = card.querySelector('.work-desc');
                                const art = card.querySelector('.work-art').getBoundingClientRect();
                                const range = document.createRange();
                                range.selectNodeContents(p.firstChild);
                                const rects = [...range.getClientRects()].filter(r => r.width > 1);
                                const lines = [];
                                let maxRight = 0;
                                for (const r of rects) {
                                    if (r.right > maxRight) maxRight = r.right;
                                    if (!lines.length || Math.abs(r.top - lines[lines.length - 1].top) > 4) {
                                        lines.push({top: r.top, width: r.width});
                                    } else {
                                        lines[lines.length - 1].width += r.width;
                                    }
                                }
                                out[name] = {
                                    lines: lines.length,
                                    lastWidth: Math.round(lines[lines.length - 1]?.width || 0),
                                    clearancePx: Math.round(art.left - maxRight),
                                };
                            }
                            return out;
                        })()""")
                        for cname, m in card_layout_metrics.items():
                            assert m["lines"] <= 2 and m["lastWidth"] >= 40 and m["clearancePx"] > 0, f"{cname} layout issue: {m}"

                        # 3) WAI-ARIA tabpanel + keyboard navigation (ArrowRight / ArrowLeft / Home / End) + aria-live + pill indicator
                        kb_ok = cdp.eval("""(() => {
                            const bar = document.getElementById('project-filters');
                            const grid = document.getElementById('works-grid');
                            const tabs = [...bar.querySelectorAll('.filter-tab')];
                            const ind = document.getElementById('filter-indicator');
                            const live = document.getElementById('filter-status');
                            const initPanel = {role: grid.getAttribute('role'), labelledBy: grid.getAttribute('aria-labelledby')};
                            const fire = (el, key) => el.dispatchEvent(new KeyboardEvent('keydown', {key, bubbles: true, cancelable: true}));
                            tabs[0].focus();
                            fire(tabs[0], 'ArrowRight');
                            const s1 = {active: document.activeElement.dataset.filter, sel: tabs[1].getAttribute('aria-selected'), ti: tabs[1].getAttribute('tabindex'), live: live.textContent, indT: ind.style.transform, labelledBy: grid.getAttribute('aria-labelledby')};
                            fire(tabs[1], 'End');
                            const s2 = {active: document.activeElement.dataset.filter, sel: tabs[2].getAttribute('aria-selected'), live: live.textContent, labelledBy: grid.getAttribute('aria-labelledby')};
                            fire(tabs[2], 'ArrowLeft');
                            const s3 = {active: document.activeElement.dataset.filter, labelledBy: grid.getAttribute('aria-labelledby')};
                            fire(tabs[1], 'Home');
                            const s4 = {active: document.activeElement.dataset.filter, sel: tabs[0].getAttribute('aria-selected'), live: live.textContent, labelledBy: grid.getAttribute('aria-labelledby')};
                            return {initPanel, s1, s2, s3, s4};
                        })()""")
                        assert kb_ok["initPanel"] == {"role": "tabpanel", "labelledBy": "filter-all"}, kb_ok
                        assert kb_ok["s1"]["active"] == "public" and kb_ok["s1"]["sel"] == "true" and kb_ok["s1"]["ti"] == "0" and "3" in kb_ok["s1"]["live"] and "translate3d(" in kb_ok["s1"]["indT"] and kb_ok["s1"]["labelledBy"] == "filter-public", kb_ok
                        assert kb_ok["s2"]["active"] == "private" and kb_ok["s2"]["sel"] == "true" and "2" in kb_ok["s2"]["live"] and kb_ok["s2"]["labelledBy"] == "filter-private", kb_ok
                        assert kb_ok["s3"]["active"] == "public" and kb_ok["s3"]["labelledBy"] == "filter-public", kb_ok
                        assert kb_ok["s4"]["active"] == "all" and kb_ok["s4"]["sel"] == "true" and "5" in kb_ok["s4"]["live"] and kb_ok["s4"]["labelledBy"] == "filter-all", kb_ok

                        # 4) 10x rapid alternating filter click stress test: zero leaving/inert residue
                        cdp.eval("""(() => {
                            const seq = ['public', 'private', 'all', 'private', 'public', 'all', 'public', 'private', 'public', 'all'];
                            for (const f of seq) document.querySelector(`[data-filter="${f}"]`).click();
                        })()""")
                        time.sleep(0.55)
                        race_state = cdp.eval("""({
                            visible: document.querySelectorAll('.work-card:not([hidden])').length,
                            leaving: document.querySelectorAll('.work-card[data-leaving]').length,
                            inert: [...document.querySelectorAll('.work-card')].filter(el => el.inert).length,
                            kchWillChange: document.querySelectorAll('.kch.is-animating').length
                        })""")
                        assert race_state["visible"] == 5 and race_state["leaving"] == 0 and race_state["inert"] == 0, f"FLIP race residue: {race_state}"

                        # 5) prefers-reduced-motion: reduce emulation
                        cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-reduced-motion", "value": "reduce"}]})
                        cdp.eval("document.querySelector('[data-filter=\"public\"]').click(); document.querySelector('[data-filter=\"all\"]').click();")
                        rm_check = cdp.eval("""({
                            matches: window.matchMedia('(prefers-reduced-motion: reduce)').matches,
                            spotDisplay: getComputedStyle(document.getElementById('page-spotlight-orb')).display,
                            visible: document.querySelectorAll('.work-card:not([hidden])').length
                        })""")
                        assert rm_check["matches"] is True and rm_check["spotDisplay"] == "none" and rm_check["visible"] == 5, rm_check
                        cdp.call("Emulation.setEmulatedMedia", {"features": []})

                        # Optional high-DPI review screenshots (written ONLY when HOME_REVIEW_SHOT_DIR is set)
                        review_dir = os.environ.get("HOME_REVIEW_SHOT_DIR")
                        if review_dir:
                            Path(review_dir).mkdir(parents=True, exist_ok=True)
                            cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "light"}]})
                            cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 2, "mobile": False})
                            cdp.eval("document.documentElement.dataset.theme = 'light'; document.querySelectorAll('.work-card[data-wait]').forEach(el => delete el.dataset.wait);")
                            time.sleep(0.15)
                            raw_light = cdp.call("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": False})
                            (Path(review_dir) / "home_desktop_light_1440.png").write_bytes(base64.b64decode(raw_light["data"]))

                            # 6) Zero-FOUC dark reload persistence + theme-color meta sync + dark screenshot
                            cdp.eval("localStorage.setItem('veilport-theme', 'dark')")
                            cdp.call("Page.reload", {"ignoreCache": False})
                            wait_until(cdp, "document.querySelector('.entry-hero h1') && document.querySelectorAll('.work-card').length === 5", "home dark reload")
                            dark_state = cdp.eval("""({
                                theme: document.documentElement.dataset.theme,
                                bg: getComputedStyle(document.body).backgroundColor,
                                metas: [...document.querySelectorAll('meta[name=\"theme-color\"]')].map(m => m.getAttribute('content'))
                            })""")
                            assert dark_state["theme"] == "dark" and dark_state["bg"] == "rgb(14, 16, 20)" and all(c == "#0e1014" for c in dark_state["metas"]), dark_state
                            cdp.eval("document.querySelectorAll('.work-card[data-wait]').forEach(el => delete el.dataset.wait); document.getAnimations().forEach(a => { if (!(a instanceof CSSAnimation)) a.finish(); });")
                            time.sleep(0.15)
                            raw_dark = cdp.call("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": False})
                            (Path(review_dir) / "home_desktop_dark_1440.png").write_bytes(base64.b64decode(raw_dark["data"]))
                            cdp.eval("localStorage.removeItem('veilport-theme'); delete document.documentElement.dataset.theme;")
                            cdp.call("Emulation.setEmulatedMedia", {"features": []})
                            cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                        else:
                            cdp.eval("localStorage.setItem('veilport-theme', 'dark')")
                            cdp.call("Page.reload", {"ignoreCache": False})
                            wait_until(cdp, "document.querySelector('.entry-hero h1') && document.querySelectorAll('.work-card').length === 5", "home dark reload")
                            dark_state = cdp.eval("""({
                                theme: document.documentElement.dataset.theme,
                                metas: [...document.querySelectorAll('meta[name=\"theme-color\"]')].map(m => m.getAttribute('content'))
                            })""")
                            assert dark_state["theme"] == "dark" and all(c == "#0e1014" for c in dark_state["metas"]), dark_state
                            # Cross-tab storage sync on home.js
                            synced = cdp.eval("""(() => {
                                localStorage.setItem('veilport-theme', 'light');
                                window.dispatchEvent(new StorageEvent('storage', {key: 'veilport-theme', newValue: 'light'}));
                                const afterLight = document.documentElement.dataset.theme;
                                localStorage.removeItem('veilport-theme');
                                window.dispatchEvent(new StorageEvent('storage', {key: 'veilport-theme', newValue: null}));
                                const afterSystem = document.documentElement.dataset.theme || '';
                                return {afterLight, afterSystem};
                            })()""")
                            assert synced == {"afterLight": "light", "afterSystem": ""}, synced
                            cdp.eval("localStorage.removeItem('veilport-theme'); delete document.documentElement.dataset.theme;")

                    if width == 390:
                        review_dir = os.environ.get("HOME_REVIEW_SHOT_DIR")
                        if review_dir:
                            Path(review_dir).mkdir(parents=True, exist_ok=True)
                            cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "light"}]})
                            cdp.call("Emulation.setDeviceMetricsOverride", {"width": 390, "height": 844, "deviceScaleFactor": 2, "mobile": True})
                            cdp.eval("document.documentElement.dataset.theme = 'light'; document.querySelectorAll('.work-card[data-wait]').forEach(el => delete el.dataset.wait);")
                            time.sleep(0.15)
                            raw_mob = cdp.call("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": False})
                            (Path(review_dir) / "home_mobile_light_390.png").write_bytes(base64.b64decode(raw_mob["data"]))
                            cdp.eval("delete document.documentElement.dataset.theme;")
                            cdp.call("Emulation.setEmulatedMedia", {"features": []})
                            cdp.call("Emulation.setDeviceMetricsOverride", {"width": 390, "height": 900, "deviceScaleFactor": 1, "mobile": True})

                    if width in (1440, 390):
                        cdp.eval("document.documentElement.dataset.theme = 'dark'")
                        check_layout(cdp, "home-dark")
                        cdp.eval("delete document.documentElement.dataset.theme")

                    cdp.call("Page.navigate", {"url": f"{base}/sub/{'A'*43}"})
                    wait_until(cdp, "document.getElementById('sub-user-title')?.textContent && !document.getElementById('sub-user-title').textContent.includes('正在加载')", f"sub portal loaded {width}")
                    assert cdp.eval("""document.querySelector('#btn-rocket').href.startsWith('sub://') &&
                        document.querySelector('#btn-rocket-rules').href.startsWith('shadowrocket://') &&
                        decodeURIComponent(document.querySelector('#btn-clash').href).includes('format=mihomo') &&
                        decodeURIComponent(document.querySelector('#btn-singbox').href).includes('format=singbox')""")
                    check_layout(cdp, "sub")
                    assert cdp.eval("document.querySelector('#sub-rocket-endpoint').innerText") == (
                        "8.8.8.8:443（IPv4 数字地址） · [2606:4700:4700:abcd:ef12:3456:7890:1234]:443（IPv6 数字地址）")
                    cdp.eval("document.querySelector('#sub-alternatives summary').click()")
                    cdp.eval("document.querySelector('[data-qr-mode=vless]').click()")
                    check_layout(cdp, "sub-vless")
                    cdp.eval("Object.defineProperty(navigator, 'clipboard', {configurable: true, value: undefined})")
                    for target, suffix in (("mihomo", "?format=mihomo&address=ip"),
                                           ("singbox", "?format=singbox&address=ip"),
                                           ("rocket", "?format=shadowrocket&address=original"),
                                           ("vless", "@8.8.8.8:443?")):
                        cdp.eval(f"document.getElementById('copy-alt-{target}').click()")
                        assert suffix in cdp.eval("document.querySelector('#sub-manual-copy').value"), target
                    sym_sub = cdp.eval("""(() => {
                        const w = window.innerWidth;
                        const rects = ['.entry-header', '.sub-portal-main', '.entry-footer'].map(s => document.querySelector(s).getBoundingClientRect());
                        const diffs = rects.map(r => Math.abs(r.left - (w - r.right)));
                        const alignLeft = Math.max(...rects.map(r => r.left)) - Math.min(...rects.map(r => r.left));
                        return {diffs, alignLeft, overflow: document.documentElement.scrollWidth - w};
                    })()""")
                    assert max(sym_sub["diffs"]) <= 2 and sym_sub["alignLeft"] <= 2 and sym_sub["overflow"] <= 1, f"sub sym {width}: {sym_sub}"
                    if width == 1440:
                        check_theme_contrast(cdp, [
                            [".wordmark", 4.5],
                            [".sub-user-title", 4.5],
                            ["#btn-rocket", 4.5],
                            ["#sub-status-pill", 4.5],
                            [".theme-opt.is-active", 4.5],
                            [".theme-opt:not(.is-active)", 4.5],
                        ], "sub")

                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                cdp.call("Page.navigate", {"url": f"{base}/panel/login"})
                wait_until(cdp, "document.getElementById('login-form')?.onsubmit", "login form loaded")
                assert cdp.eval("document.querySelector('.login-description').textContent") == "管理主机、多平台配置分发与流量监测"
                for width in (320, 390, 1440):
                    cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
                    check_layout(cdp, "login")
                check_theme_contrast(cdp, [
                    [".wordmark", 4.5],
                    [".login-symbol", 4.5],
                    [".login-box h1", 4.5],
                    [".remember-option", 4.5],
                    [".remember-hint", 4.5],
                    ["#login-form button[type=\"submit\"]", 4.5],
                    [".entry-link", 4.5],
                    [".theme-opt.is-active", 4.5],
                    [".theme-opt:not(.is-active)", 4.5],
                ], "login")
                sym_login = cdp.eval("""(() => {
                    const w = window.innerWidth;
                    const rects = ['.entry-header', '.entry-footer'].map(s => document.querySelector(s).getBoundingClientRect());
                    const box = document.querySelector('.login-box').getBoundingClientRect();
                    return {
                        hdrDiff: Math.abs(rects[0].left - (w - rects[0].right)),
                        boxDiff: Math.abs(box.left - (w - box.right)),
                    };
                })()""")
                assert sym_login["hdrDiff"] <= 2 and sym_login["boxDiff"] <= 2, sym_login
                cdp.eval("""(() => {
                    const f = document.getElementById('login-form');
                    f.elements.username.value = 'admin';
                    f.elements.password.value = 'InitPass1234';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "location.pathname === '/panel/' && document.getElementById('users-list')?.children.length > 0 && !document.querySelector('[data-view=\"hosts\"]').disabled", "panel loaded")

                check_dialogs(cdp)
                cdp.eval("view('overview')")
                with patch.object(app, 'probe_entries', side_effect=ValueError("模拟请求中断")):
                    cdp.eval("$('test-link').click()")
                    wait_until(cdp, "!busy && $('notice').textContent.includes('模拟请求中断')", "probe request failed")
                    assert cdp.eval("!$('test-link').disabled && $('probe-result').textContent.includes('重试')")
                cdp.eval("$('test-link').click()")
                wait_until(cdp, "!busy && $('probe-result').textContent.includes('3/4')", "domain failure, numeric success")
                assert cdp.eval("$('probe-result').querySelectorAll('small.error').length === 1 && !!$('probe-result').querySelector('strong.error')")
                for width in (320, 390, 1440):
                    cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
                    check_layout(cdp, "probe-partial")
                print("ADDRESS_FALLBACK_AND_PROBE_OK")
                # 0. Verify host switcher, infra panel, card actions, and hosted edit host name
                assert cdp.eval("document.getElementById('infra-panel').hidden === false"), "infra panel must be visible when infra is present"
                infra_snap = cdp.eval("""(() => ({
                    mode: document.getElementById('infra-mode-state').textContent,
                    vault: document.getElementById('infra-vault-state').textContent,
                    cert: document.getElementById('infra-vault-cert').textContent,
                    domain: document.getElementById('infra-vault-domain').textContent,
                    timers: document.getElementById('infra-timers-state').textContent,
                    pill: document.getElementById('infra-pill').textContent,
                }))()""")
                assert infra_snap["mode"] == "Nginx + Certbot", infra_snap
                assert infra_snap["vault"] == "运行中", infra_snap
                assert "68.5" in infra_snap["cert"], infra_snap
                assert infra_snap["domain"] == "vault.example.com", infra_snap
                assert infra_snap["timers"] == "每日备份已启用", infra_snap
                assert infra_snap["pill"] == "运行正常", infra_snap
                apps_list_snap = cdp.eval("""(() => ({
                    hidden: document.getElementById('infra-apps-list').hidden,
                    text: document.getElementById('infra-apps-list').textContent,
                    count: document.querySelectorAll('#infra-apps-list .infra-app-chip').length,
                }))()""")
                assert apps_list_snap["hidden"] is False and apps_list_snap["count"] == 2, apps_list_snap
                assert "infra-ntfy" in apps_list_snap["text"] and "notify.example.com" in apps_list_snap["text"], apps_list_snap
                assert "infra-goatcounter" in apps_list_snap["text"] and "stats.example.com" in apps_list_snap["text"], apps_list_snap
                assert "vault" in cdp.eval("document.querySelector('#dnspod-config-panel .dnspod-intro').textContent"), "dnspod panel must mention vault subdomain"
                print("INFRA_PANEL_UI_OK")
                assert cdp.eval("document.getElementById('overview-host-select').hidden === false"), "overview host switcher visible with multi hosts"
                assert cdp.eval("![...document.querySelectorAll('#hosts-list .pill')].some(p => p.textContent === '当前查看')"), "no confusing 当前查看 pill"
                assert cdp.eval("document.querySelectorAll('#hosts-list .host-card').length === [...document.querySelectorAll('#hosts-list .host-actions button.button')].filter(b => b.textContent === '查看运行状态').length"), "each card has 查看运行状态 button"
                assert cdp.eval("document.getElementById('expiry-alert-banner') === null"), "host expiry banner must be removed"
                assert cdp.eval("document.getElementById('host-expiry-pill') === null"), "host expiry pill must be removed"
                # Edit down-vps name via UI edit dialog
                cdp.eval("document.querySelector('[data-view=\"hosts\"]').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'hosts'", "hosts view for edit")
                check_retirement_menu(cdp, 'hosted-remove', '移除并清理')
                assert cdp.eval("""(() => {
                    const cards = [...document.querySelectorAll('#hosts-list .host-card')];
                    const remove = card => [...card.querySelectorAll('button')].find(b => b.textContent === '移除并清理');
                    let message = '';
                    const original = window.confirm;
                    window.confirm = text => { message = text; return false; };
                    try { remove(cards[2]).click(); } finally { window.confirm = original; }
                    return !remove(cards[0]) && message.includes('8.8.4.4') &&
                        !cards.some(c => /退役并清理|已销毁主机清理/.test(c.textContent));
                })()"""), "hosted removal excludes the website itself and local cleanup"
                cdp.eval("""(() => {
                    const cards = [...document.querySelectorAll('#hosts-list .host-card')];
                    cards[2].querySelector('.host-more summary').click();
                    [...cards[2].querySelectorAll('.host-more button')].find(b => b.textContent === '编辑').click();
                })()""")
                wait_until(cdp, "document.getElementById('edit-host-dialog').open", "edit host dialog open")
                assert cdp.eval("document.querySelector('#edit-host-form input[name=\"expires_date\"]') === null"), "host edit form must not have expires_date"
                cdp.eval("""(() => {
                    const f = document.getElementById('edit-host-form');
                    f.elements.name.value = '德国法兰克福 200 Mbps';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!document.getElementById('edit-host-dialog').open && document.getElementById('hosts-list').textContent.includes('德国法兰克福 200 Mbps')", "saved host name on down-vps")

                # 1. Test view-users order & multi-VPS usage filter
                cdp.eval("document.querySelector('[data-view=\"users\"]').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'users'", "users view active")
                order_ok = cdp.eval("""(() => {
                    const uRect = document.getElementById('users-list-panel').getBoundingClientRect();
                    const dRect = document.getElementById('usage-dashboard').getBoundingClientRect();
                    return !document.querySelector('.monitor-banner') && uRect.top < dRect.top;
                })()""")
                assert order_ok, "独立配置列表必须直接位于历史趋势之上且无独立监测横幅"

                # Check per-user VPS dropdown options (default + site_b + down-vps)
                opts = cdp.eval("[...document.querySelectorAll('.user-server-select')[0].options].map(o => o.textContent)")
                assert opts == ["默认・美国西雅图 5000 Mbps", "美国洛杉矶 100 Mbps", "德国法兰克福 200 Mbps"], f"unexpected opts: {opts}"

                # Check status bar in 'all' mode
                scope_text = cdp.eval("document.getElementById('usage-scope-status-text').textContent")
                assert "已采集 1 台" in scope_text and "未开启监测：美国洛杉矶 100 Mbps" in scope_text and "不可用：德国法兰克福 200 Mbps" in scope_text, scope_text

                # Select site_b (monitor_off)
                cdp.eval("(() => { const s = document.getElementById('usage-host-filter'); s.value = 'site_b'; s.dispatchEvent(new Event('change')); })()")
                assert cdp.eval("document.getElementById('kpi-all-total').textContent") == "未开启"
                assert not cdp.eval("document.getElementById('usage-goto-hosts').hidden")

                # Click goto-hosts and test host card monitoring toggle in view-hosts
                cdp.eval("document.getElementById('usage-goto-hosts').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'hosts'", "navigated to hosts from usage")
                mon_texts = cdp.eval("[...document.querySelectorAll('.host-monitor-status')].map(el => el.textContent)")
                assert mon_texts == ["流量监测：开启", "流量监测：已关闭", "流量监测：暂时不可用"], f"unexpected mon_texts: {mon_texts}"

                # Toggle site_b monitoring ON from host card '更多' menu (skip native confirm)
                cdp.eval("window.confirm = () => true")
                cdp.eval("""(() => {
                    const cards = [...document.querySelectorAll('#hosts-list .host-card')];
                    const dgCard = cards[1];
                    dgCard.querySelector('.host-more summary').click();
                    const btn = [...dgCard.querySelectorAll('.host-more button')].find(b => b.textContent === '开启流量监测');
                    btn.click();
                })()""")
                wait_until(cdp, "[...document.querySelectorAll('.host-monitor-status')][1].textContent === '流量监测：开启'", "site_b monitoring toggled ON")
                # Toggle back OFF to keep remaining assertions intact
                cdp.eval("""(() => {
                    const cards = [...document.querySelectorAll('#hosts-list .host-card')];
                    const dgCard = cards[1];
                    dgCard.querySelector('.host-more summary').click();
                    const btn = [...dgCard.querySelectorAll('.host-more button')].find(b => b.textContent === '关闭流量监测');
                    btn.click();
                })()""")
                wait_until(cdp, "[...document.querySelectorAll('.host-monitor-status')][1].textContent === '流量监测：已关闭'", "site_b monitoring toggled OFF")

                cdp.eval("document.querySelector('[data-view=\"users\"]').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'users'", "back to users")
                assert cdp.eval("document.getElementById('subscription-target').offsetParent !== null"), "default sub picker visible in users view"
                assert cdp.eval("Boolean(document.getElementById('users-list-panel').contains(document.getElementById('publish-subscription')))"), "publish button inside users-list-panel"

                # Select down-vps (unavailable) -> must not display 0 MB
                cdp.eval("(() => { const s = document.getElementById('usage-host-filter'); s.value = 'down-vps'; s.dispatchEvent(new Event('change')); })()")
                assert cdp.eval("document.getElementById('kpi-all-total').textContent") == "不可用"

                # Back to all hosts + select uid1 -> show per-VPS distribution
                cdp.eval("""(() => {
                    const h = document.getElementById('usage-host-filter'); h.value = 'all'; h.dispatchEvent(new Event('change'));
                    const u = document.getElementById('usage-user-filter'); u.value = '""" + uid1 + """'; u.dispatchEvent(new Event('change'));
                })()""")
                breakdown_title = cdp.eval("document.querySelector('.usage-subtable-title').textContent")
                assert breakdown_title == "「我的」在各 VPS 的流量分布", breakdown_title

                # Check subscription Profile-Title header in loopback
                sub_req = urllib.request.Request(f"{base}/sub/{'A'*43}?format=shadowrocket")
                with urllib.request.urlopen(sub_req) as resp:
                    assert resp.status == 200
                    assert resp.headers.get("Profile-Title") == "base64:" + base64.b64encode(b"example.com").decode()

                # Reset user filter to all
                cdp.eval("(() => { const u = document.getElementById('usage-user-filter'); u.value = 'all'; u.dispatchEvent(new Event('change')); })()")

                # 2. Test three-step enrollment wizard in hosted mode
                cdp.eval("document.querySelector('[data-view=\"hosts\"]').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'hosts'", "hosts view active")
                cdp.eval("document.getElementById('add-host').click()")
                wait_until(cdp, "!document.getElementById('host-enrollment').hidden", "enroll pane visible")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"prepare\"]').hidden"), "step 1 should be visible"
                assert "outputs/vps-control/app.py" in cdp.eval("document.getElementById('guide-start-command').textContent"), "guide-start-command auto-locates"
                assert cdp.eval("document.getElementById('host-form') === null"), "host-form must be removed in hosted"

                # Step 1 -> Step 2 via wizard-hosted-diag
                cdp.eval("document.getElementById('wizard-hosted-diag').click()")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"connect\"]').hidden"), "step 2 should be visible"
                assert cdp.eval("!document.getElementById('hosted-enroll-panel').hidden"), "hosted-enroll-panel visible"

                # Run hosted status diagnostic
                cdp.eval("document.getElementById('hosted-diag-status').click()")
                wait_until(cdp, "!document.getElementById('hosted-diag-output').hidden && document.getElementById('hosted-diag-output').textContent.includes('美国西雅图')", "diag status output")

                # Step 2 -> Step 1 via wizard-back-prepare
                cdp.eval("document.getElementById('wizard-back-prepare').click()")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"prepare\"]').hidden"), "back to step 1 works"

                # Step 1 -> Step 2 -> Step 3 -> Step 2 -> Step 1 via buttons and step bar
                cdp.eval("document.getElementById('wizard-to-connect').click()")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"connect\"]').hidden")
                cdp.eval("document.getElementById('wizard-to-followup').click()")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"followup\"]').hidden"), "step 3 visible"
                assert cdp.eval("document.querySelectorAll('#hosted-authorized-list .hosted-auth-item').length === 3"), "3 hosts in step 3"
                cdp.eval("document.getElementById('wizard-back-connect').click()")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"connect\"]').hidden"), "back to step 2 works"
                cdp.eval("document.querySelector('[data-wizard-jump=\"followup\"]').click()")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"followup\"]').hidden"), "step pill jump works"

                # 3. Check migration terminology, simplified hosted layout & platform switcher
                for dead_id in ("retirement-check", "migrate", "website-rehearsal", "grant-web-access"):
                    assert cdp.eval(f"document.getElementById('{dead_id}') === null"), f"{dead_id} must be removed"
                cdp.eval("document.querySelector('[data-view=\"migration\"]').click()")
                mig_text = cdp.eval("document.getElementById('view-migration').innerText")
                assert "更换服务器" in mig_text and "更换主机" not in mig_text and "把配置带到下一台" not in mig_text
                assert cdp.eval("document.getElementById('hosted-migration-guide').offsetParent !== null"), "hosted guide must be visible"
                assert cdp.eval("document.getElementById('website-migration').offsetParent === null"), "local migration card must be hidden in hosted"
                assert cdp.eval("document.getElementById('dnspod-config-panel').offsetParent === null"), "DNSPod config card must be hidden in hosted"
                assert cdp.eval("document.getElementById('publish-subscription').offsetParent === null"), "default sub VPS moved out of migration view"
                assert cdp.eval("document.getElementById('disaster-center').offsetParent !== null"), "full-site encrypted disaster center must be visible"
                for removed_id in ("backup", "restore", "backup-file", "backup-preview", "backup-host-select", "backup-host-name"):
                    assert cdp.eval(f"document.getElementById('{removed_id}') === null"), f"legacy JSON backup element {removed_id} must be removed"
                assert cdp.eval("document.querySelector('.advanced-json-backup') === null"), "legacy JSON details block must be removed"
                assert "outputs/vps-control/app.py" in cdp.eval("document.getElementById('migration-local-command').textContent")
                cdp.eval("document.querySelector('#hosted-migration-guide [data-guide-system=\"windows\"]').click()")
                assert "Get-ChildItem" in cdp.eval("document.getElementById('migration-local-command').textContent"), "windows auto-locate switch works"
                cdp.eval("document.querySelector('#hosted-migration-guide [data-guide-system=\"mac\"]').click()")
                assert "find " in cdp.eval("document.getElementById('migration-local-command').textContent"), "mac auto-locate switch restores"

                # 4. Responsive overflow check across 5 widths x all 5 views
                for width in (320, 390, 768, 1024, 1440):
                    cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 844, "deviceScaleFactor": 1, "mobile": width < 640})
                    cdp.eval("document.querySelector('#notice .notice-close')?.click()")
                    for v in ("overview", "users", "hosts", "migration", "settings"):
                        cdp.eval(f"document.querySelector('[data-view=\"{v}\"]').click()")
                        if v == "hosts":
                            cdp.eval("document.querySelector('[data-host-pane=inventory]').click()")
                        if width in (320, 390, 1440):
                            check_layout(cdp, v)
                        if v == "hosts":
                            cdp.eval("document.getElementById('add-host').click()")
                            for step in ("prepare", "connect", "followup"):
                                cdp.eval(f"document.querySelector('[data-wizard-jump=\"{step}\"]').click()")
                                if width in (320, 390, 1440):
                                    check_layout(cdp, "host-" + step)
                                overflow = cdp.eval("document.documentElement.scrollWidth - window.innerWidth")
                                assert overflow <= 1, f"Hosted overflow at {width}px hosts/{step}: {overflow}px"
                        else:
                            overflow = cdp.eval("document.documentElement.scrollWidth - window.innerWidth")
                            assert overflow <= 1, f"Hosted overflow at {width}px {v}: {overflow}px"
                    if width in (1440, 390):
                        cdp.eval("document.querySelector('[data-view=\"overview\"]').click()")
                        ws_sym = cdp.eval("""(() => {
                            const mn = document.querySelector('main').getBoundingClientRect();
                            const pan = document.querySelector('#view-overview .speed-panel').getBoundingClientRect();
                            const lbl = document.querySelector('.toolbar-label').getBoundingClientRect();
                            const acts = document.querySelector('.toolbar-actions').getBoundingClientRect();
                            return {
                                leftGap: pan.left - mn.left,
                                rightGap: mn.right - pan.right,
                                mainDiff: Math.abs((pan.left - mn.left) - (mn.right - pan.right)),
                                tbLeftDiff: Math.abs(lbl.left - pan.left),
                                tbRightDiff: Math.abs(acts.right - pan.right),
                            };
                        })()""")
                        assert ws_sym["mainDiff"] <= 2, f"Console symmetry at {width}px: {ws_sym}"
                        if width == 1440:
                            assert ws_sym["tbLeftDiff"] <= 2 and ws_sym["tbRightDiff"] <= 2, f"Toolbar-to-panel symmetry at 1440px: {ws_sym}"

                # 5. Test settings host indicator, removed radar panel & 8-char password change
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                cdp.eval("document.querySelector('[data-view=\"settings\"]').click()")
                assert cdp.eval("document.getElementById('settings-host-select').hidden === false"), "settings host switcher visible with multi hosts"
                assert "美国西雅图" in cdp.eval("document.getElementById('settings-host-label').textContent"), "settings shows current host name"
                assert cdp.eval("document.querySelector('.radar-panel') === null && document.getElementById('radar-run-now') === null && document.getElementById('radar-test-push') === null && document.getElementById('radar-refresh') === null"), "radar panel completely removed"
                cdp.eval("""(() => {
                    document.querySelector('[data-settings-tab="billing"]')?.click();
                    const f = document.getElementById('password-form');
                    f.elements.old_password.value = 'InitPass1234';
                    f.elements.new_password.value = 'Pass1234';
                    f.dispatchEvent(new Event('submit', {cancelable: true}));
                })()""")
                wait_until(cdp, "location.pathname === '/panel/login'", "redirected to login after 8-char password change")
                print("HOSTED_BROWSER_VERIFICATION_OK")
            finally:
                server.shutdown()


def run_local_verification(cdp):
    with tempfile.TemporaryDirectory() as tmp:
        data_dir = Path(tmp)
        token = "local_test_token_123456"
        hosts = []

        enroll_sites = ["site_a"]
        enroll_role = {"value": "add"}

        def fake_enrollment_sites():
            result = {"role": enroll_role["value"], "sites": list(enroll_sites)}
            if len(enroll_sites) > 1 and confirm_calls["count"] == 1:
                result["pending_handover"] = {"source_id": "site_a", "target_id": "site_b-2"}
            return result

        mig_state = {
            "source_id": "site_a",
            "target_id": "site_b-2",
            "target_ipv6": "2001:db8::42", "ipv6_endpoint": "v6.example.com",
            "state": "awaiting_confirmation",
            "phase": "confirm_cutover",
            "archive": "/tmp/offsite-backup-20261202-193344-test.tar.gz.enc",
            "steps": [
                "加密备份已创建并解密核验",
                "原证书、原登录、原订阅和 443 分流隔离验证通过",
                "目标持久服务、可信 HTTPS、原管理员、原订阅、443 分流和真实出口通过",
                "停在确认切换；生产 DNS 与订阅来源未改变",
            ],
            "checks": {
                "https": True, "original_admin": True, "merged_host_page": True,
                "subscriptions": 1, "shared_443": True, "exit_ip": "192.0.2.19", "persistent_services": True,
            },
        }

        dns_ready = {"value": False}
        confirm_calls = {"count": 0}
        dnspod_cfg = {"configured": False, "secret_id_masked": "", "domain": "example.com", "endpoint": "dnspod.tencentcloudapi.com", "updated_at": None}

        def fake_dnspod_records(ip="192.0.2.18"):
            return [
                {"subdomain": "@", "fqdn": "example.com", "addresses": [ip], "aaaa_addresses": [], "a": [{"TTL": 600}], "aaaa": []},
                {"subdomain": "node", "fqdn": "node.example.com", "addresses": [ip], "aaaa_addresses": [], "a": [{"TTL": 600}], "aaaa": []},
            ]

        dns_writes = []
        def fake_manage_dnspod(body):
            op = body.get("op") or "status"
            if op in ("preview_aaaa", "switch_aaaa"):
                if op == "switch_aaaa":
                    dns_writes.append(body)
                return {"fqdn": "v6.example.com", "target_ipv6": "2001:db8::42"}
            if op == "status":
                return dict(dnspod_cfg)
            if op == "save":
                assert body.get("secret_id") and body.get("secret_key"), body
                dnspod_cfg.update({
                    "configured": True,
                    "secret_id_masked": "AKID****7890",
                    "domain": body.get("domain") or "example.com",
                    "updated_at": 1700000000,
                })
                return {"status": dict(dnspod_cfg), "records": fake_dnspod_records("192.0.2.18")}
            if op == "test":
                return {"status": dict(dnspod_cfg), "records": fake_dnspod_records("192.0.2.19" if confirm_calls["count"] else "192.0.2.18")}
            if op == "clear":
                dnspod_cfg.update({"configured": False, "secret_id_masked": "", "updated_at": None})
                return {"status": dict(dnspod_cfg)}
            raise AssertionError(op)

        backup_calls = []
        mock_node, mock_usage = build_mock_hosts_and_nodes()[4:]
        def fake_action(req):
            act = req.get("action")
            if act == "offsite_backup":
                backup_calls.append(req)
                return {"archive": "/project/outputs/vps-control/.local/offsite-test-current.tar.gz.enc", "member_count": 12}
            if act == "website_migration_status":
                return {"migration": copy.deepcopy(mig_state)}
            if act == "website_migration_cutover_check":
                ip = "192.0.2.19" if dns_ready["value"] else "192.0.2.18"
                ready = dns_ready["value"]
                return {
                    "dns": {
                        "target_ip": "192.0.2.19",
                        "dns_ready": ready,
                        "dnspod_configured": dnspod_cfg["configured"],
                        "authoritative_ready": False,
                        "records": [
                            {"name": "example.com", "addresses": [ip], "matched": ready, "authoritative_addresses": [ip] if dnspod_cfg["configured"] else None, "authoritative_matched": ready if dnspod_cfg["configured"] else None, "error": None},
                            {"name": "node.example.com", "addresses": [ip], "matched": ready, "authoritative_addresses": [ip] if dnspod_cfg["configured"] else None, "authoritative_matched": ready if dnspod_cfg["configured"] else None, "error": None},
                        ],
                    },
                    "migration": copy.deepcopy(mig_state),
                }
            if act == "website_migration_confirm_cutover":
                confirm_calls["count"] += 1
                if confirm_calls["count"] == 2:
                    mig_state["handover"] = {"ok": True}
                mig_state["state"] = "completed"
                mig_state["phase"] = "completed"
                mig_state["dns_auto_switched"] = dnspod_cfg["configured"]
                mig_state["steps"].append("已通过 DNSPod API 自动将 example.com（@）与 node.example.com（node）切换至 192.0.2.19，并启用新站 HTTPS 域名证书自动续签（certbot.timer）")
                return copy.deepcopy(mig_state)
            if act == "status":
                installed = req["host_id"] == "site_b-2"
                return {
                    "installed": installed, "active": installed, "os": "Debian 13",
                    "node": mock_node if installed else None,
                    "usage_summary": mock_usage if installed else None,
                    "uptime_seconds": 100, "memory_total": 1000, "memory_used": 100,
                    "disk_total": 10000, "disk_used": 1000, "load": 0.1,
                    "network": {"congestion_control": "bbr", "can_revert": False},
                }
            if act == "measurements":
                return {"measurements": [], "device_measurements": []}
            return {}

        deletions = []
        recoveries = []

        def fake_manage_hosts(body):
            if body.get("op") in ("revoke_enrollment", "resume_enrollment"):
                recoveries.append(body)
                return {"hosts": hosts, "pending_enrollments": []}
            if body.get("op") == "delete":
                deletions.append(body)
                if len(deletions) == 1:
                    raise ValueError("仍有个人订阅依赖")
                if len(deletions) == 2:
                    next(h for h in hosts if h["id"] == body["host_id"])["revocation"] = {"state": "unknown"}
                    raise ValueError("撤销超时")
                hosts[:] = [h for h in hosts if h["id"] != body["host_id"]]
                return {"hosts": hosts, "pending_enrollments": []}
            if body.get("op") == "scan_fingerprint":
                return {"host": body["host"], "port": body["port"], "fingerprint": "SHA256:" + "A" * 43, "previously_trusted": True}
            if body.get("op") == "update":
                target = next(h for h in hosts if h["id"] == body["host_id"])
                target["name"] = body["name"]
                assert "expires_date" not in body, f"unexpected expires_date in host update: {body}"
                assert body.get("sync_panel_id") == "site_a", f"missing sync_panel_id: {body}"
                if body["name"] == "SyncFailTest":
                    return {"hosts": hosts, "web_sync": {"synced": False, "panels": [], "error": "模拟远端超时"}}
                return {"hosts": hosts, "web_sync": {"synced": True, "panels": ["site_a"], "error": None}}
            if "host" in body:
                hosts.append({
                    "id": "new-vps", "name": "日本东京 1000 Mbps",
                    "host": body["host"]["host"], "port": int(body["host"].get("port") or 22),
                    "user": body["host"].get("user") or "root",
                    "managed_identity": True,
                })
                return {"hosts": hosts, "pending_enrollments": []}
            return {"hosts": hosts, "pending_enrollments": []}

        class LocalTestHandler(app.Handler):
            pass

        with patch.object(app, "DATA", data_dir), \
                patch.object(app, "TOKEN", token), \
                patch.object(app, "enrollment_sites", side_effect=fake_enrollment_sites), \
                patch.object(app, "manage_dnspod", side_effect=fake_manage_dnspod), \
                patch.object(app, "manage_hosts", side_effect=fake_manage_hosts), \
                patch.object(app, "action", side_effect=fake_action):
            app.save_hosts({"hosts": hosts})
            server = app.ThreadingHTTPServer(("127.0.0.1", 0), LocalTestHandler)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                cdp.call("Page.navigate", {"url": f"{base}/#token={token}"})
                wait_until(cdp, "document.getElementById('host-enrollment') && !document.getElementById('host-enrollment').hidden", "local enroll loaded")
                wait_until(cdp, "document.getElementById('enrollment-title').textContent.includes('为已有网站添加 VPS')", "role detected")

                # Step 1 -> Step 2 -> Step 1 -> Step 2
                assert cdp.eval("document.getElementById('guide-key-terminal-wrap').open === false"), "manual terminal key guide collapsed by default"
                cdp.eval("document.getElementById('wizard-to-connect').click()")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"connect\"]').hidden")
                cdp.eval("document.getElementById('wizard-back-prepare').click()")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"prepare\"]').hidden")
                cdp.eval("document.getElementById('wizard-to-connect').click()")

                assert cdp.eval("document.querySelector('[data-auth-mode=key]').getAttribute('aria-pressed') === 'true'")
                cdp.eval("document.querySelector('[data-auth-mode=password]').click()")
                # Fill form & submit -> auto Step 3 -> back to Step 2 -> forward to Step 3
                cdp.eval("""(() => {
                    const f = document.getElementById('host-form');
                    f.elements.host.value = '203.0.113.50';
                    f.elements.password.value = 'SecretPass123';
                    f.elements.host_key_fingerprint.value = 'SHA256:' + 'A'.repeat(43);
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!document.querySelector('[data-enroll-step=\"followup\"]').hidden", "local step 3 reached")
                assert "日本东京" in cdp.eval("document.getElementById('enrollment-progress').textContent")
                cdp.eval("document.getElementById('wizard-back-connect-local').click()")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"connect\"]').hidden")
                assert not cdp.eval("document.getElementById('wizard-to-followup-local').hidden")
                cdp.eval("document.getElementById('wizard-to-followup-local').click()")
                assert cdp.eval("!document.querySelector('[data-enroll-step=\"followup\"]').hidden")

                # Check local site sync, authorized card badge, 查看运行状态 jump, fixed migration source & closable notice
                hosts.insert(0, {
                    "id": "site_a", "name": "美国西雅图 5000 Mbps",
                    "host": "192.0.2.18", "port": 2222, "user": "root",
                    "managed_identity": True,
                })
                hosts.append({
                    "id": "site_b-2", "name": "美国洛杉矶 100 Mbps",
                    "host": "192.0.2.19", "port": 22, "user": "root",
                    "managed_identity": True,
                    "web_access": {"panel_id": "site_a", "target_id": "site_b-2", "state": "authorized", "expires_at": None},
                })
                cdp.eval("work('同步主机', async () => { await loadHosts('site_a'); await detectEnrollmentSites(); await refresh(); })")
                wait_until(cdp, "document.body.dataset.busy !== 'true' && !document.querySelector('[data-view=\"migration\"]').disabled && document.getElementById('site-server-name').textContent.includes('美国西雅图')", "local site server detected automatically")

                # Verify host card badges & actions on Site B
                cdp.eval("document.querySelector('[data-view=\"hosts\"]').click()")
                dg_checks = cdp.eval("""(() => {
                    const cards = [...document.querySelectorAll('#hosts-list .host-card')];
                    const dg = cards.find(c => c.textContent.includes('美国洛杉矶'));
                    const pills = [...dg.querySelectorAll('.pill')].map(p => p.textContent);
                    const outerBtns = [...dg.querySelectorAll('.host-actions > button')].map(b => b.textContent);
                    const moreBtns = [...dg.querySelectorAll('.host-more button')].map(b => b.textContent);
                    return {pills, outerBtns, moreBtns};
                })()""")
                assert "公网已授权" in dg_checks["pills"], dg_checks
                assert "续期 / 重试网站授权" not in dg_checks["outerBtns"], dg_checks
                assert "重新验证网站授权" in dg_checks["moreBtns"] and "撤销网站授权" in dg_checks["moreBtns"], dg_checks

                # Click 查看运行状态 on Site B -> jumps straight to overview & selects site_b-2
                cdp.eval("""(() => {
                    const dg = [...document.querySelectorAll('#hosts-list .host-card')].find(c => c.textContent.includes('美国洛杉矶'));
                    [...dg.querySelectorAll('.host-actions > button')].find(b => b.textContent === '查看运行状态').click();
                })()""")
                wait_until(cdp, "document.body.dataset.busy !== 'true' && document.getElementById('main').dataset.activeView === 'overview' && document.getElementById('overview-host-select').value === 'site_b-2'", "查看运行状态 switches to overview on site_b-2")
                overview_bar = cdp.eval("""(() => ({
                    kicker: document.querySelector('.host-context-bar .overline')?.textContent || '',
                    hostName: document.getElementById('overview-host-name')?.textContent || '',
                    hostRole: document.getElementById('overview-host-role')?.textContent || '',
                    hostMeta: document.getElementById('overview-host-meta')?.textContent || '',
                    firstOptionVal: document.getElementById('overview-host-select')?.options?.[0]?.value || '',
                    firstOptionText: document.getElementById('overview-host-select')?.options?.[0]?.textContent || '',
                }))()""")
                assert overview_bar["kicker"] == "当前主机", overview_bar
                assert "美国洛杉矶" in overview_bar["hostName"], overview_bar
                assert overview_bar["hostRole"] == "独立节点", overview_bar
                assert "192.0.2.19" in overview_bar["hostMeta"], overview_bar
                assert overview_bar["firstOptionVal"] == "site_a" and "网站服务器" in overview_bar["firstOptionText"], overview_bar

                # Switch to migration while viewing site_b-2 -> source MUST stay site_a!
                cdp.eval("document.querySelector('[data-view=\"migration\"]').click()")
                assert "美国西雅图 5000 Mbps" in cdp.eval("document.getElementById('migration-source').textContent"), "migration source stays site server even when viewing site_b"
                assert cdp.eval("document.getElementById('hosted-migration-guide').offsetParent === null"), "hosted guide must be hidden locally"
                assert cdp.eval("document.getElementById('bootstrap-website-card').hidden === true"), "bootstrap card hidden when site already exists"
                assert cdp.eval("document.querySelector('.advanced-json-backup') === null && document.getElementById('backup') === null && document.getElementById('restore') === null"), "legacy JSON backup removed in local mode"
                assert cdp.eval("document.getElementById('offsite-backup').offsetParent !== null"), "offsite encrypted backup must be visible in local mode"
                cdp.eval("document.getElementById('offsite-backup').click()")
                wait_until(cdp, "document.body.dataset.busy !== 'true' && document.getElementById('offsite-backup-result').textContent.includes('offsite-test-current.tar.gz.enc')", "offsite encrypted backup verified")
                assert [r["action"] for r in backup_calls] == ["offsite_backup"] and backup_calls[0]["host_id"] == "site_a"
                print("LOCAL_ENCRYPTED_BACKUP_UI_OK")
                assert cdp.eval("document.getElementById('website-migration').disabled === true"), "website-migration disabled without target"
                assert cdp.eval("getComputedStyle(document.getElementById('website-migration')).cursor") == "not-allowed", "disabled button cursor must be not-allowed, not wait"
                assert "选择目标服务器" in cdp.eval("document.getElementById('migration-action-hint').textContent")
                cdp.eval("(() => { const s = document.getElementById('migration-target'); s.value = 'site_b-2'; s.dispatchEvent(new Event('change')); })()")
                assert cdp.eval("document.getElementById('website-migration').disabled === false"), "website-migration directly enabled after target selection"
                # Verify action buttons are grouped right-aligned together (never floating in center) and notice is sticky
                btn_layout = cdp.eval("""(() => {
                    const footer = document.querySelector('#view-migration .form-footer');
                    const ref = document.getElementById('website-migration-refresh');
                    const mig = document.getElementById('website-migration');
                    const fRect = footer.getBoundingClientRect();
                    const rRect = ref.getBoundingClientRect();
                    const mRect = mig.getBoundingClientRect();
                    const noticePos = getComputedStyle(document.getElementById('notice')).position;
                    return {
                        gap: Math.round(mRect.left - rRect.right),
                        topDiff: Math.round(Math.abs(rRect.top - mRect.top)),
                        rightDiff: Math.round(Math.abs(fRect.right - mRect.right)),
                        noticePos,
                    };
                })()""")
                assert 0 <= btn_layout["gap"] <= 24, f"buttons must stay grouped together: {btn_layout}"
                assert btn_layout["topDiff"] <= 4 and btn_layout["rightDiff"] <= 4, f"buttons must align on right edge: {btn_layout}"
                assert btn_layout["noticePos"] == "sticky", f"notice bar must be sticky: {btn_layout}"
                wait_until(cdp, "!document.getElementById('website-migration-result').hidden && document.getElementById('website-migration-confirm') !== null", "cutover UI & confirm button rendered")
                mig_html = cdp.eval("document.getElementById('website-migration-result').innerText")
                assert "可信 HTTPS" in mig_html and "原订阅（1 条）" in mig_html and '{"https":' not in mig_html, mig_html
                assert "v6.example.com 的 AAAA → 2001:db8::42" in mig_html
                assert "确认切换并正式上线" in mig_html, mig_html
                assert cdp.eval("document.querySelector('[data-mig-step=\"cutover\"]').classList.contains('is-wait')")
                # Path A: without DNSPod config & DNS pointing to old IP -> inline mismatch error + config CTA, confirm_cutover blocked
                assert cdp.eval("document.getElementById('website-migration-config-dnspod') !== null"), "config DNSPod shortcut button shown when unconfigured"
                cdp.eval("document.getElementById('website-migration-confirm').click()")
                wait_until(cdp, "document.body.dataset.busy !== 'true' && document.querySelector('.migration-cutover-feedback.is-error') !== null", "inline DNS mismatch error shown immediately")
                err_txt = cdp.eval("document.getElementById('website-migration-result').innerText")
                assert "未匹配目标" in err_txt and "尚未在本机配置 DNSPod" in err_txt, err_txt
                assert confirm_calls["count"] == 0, "must not run confirm_cutover before DNS switched"
                for width in (320, 390, 1440):
                    cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
                    check_layout(cdp, "local-migration")
                # Path B: configure local DNSPod credentials -> button flips to auto-cutover and completes in 1 click without DoH propagation wait
                cdp.eval("""(() => {
                    const f = document.getElementById('dnspod-form');
                    f.elements.secret_id.value = 'AKID12345678907890';
                    f.elements.secret_key.value = 'MockSecretKey999';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "document.body.dataset.busy !== 'true' && document.getElementById('dnspod-status-pill').textContent.includes('已配置')", "DNSPod credentials saved locally")
                assert "AKID****7890" in cdp.eval("document.getElementById('dnspod-configured-summary').textContent")
                assert cdp.eval("document.getElementById('website-migration-confirm').textContent === '一键切换 DNS 并正式上线'")
                assert cdp.eval("document.getElementById('website-migration-config-dnspod') === null"), "shortcut button hidden after DNSPod configured"
                cdp.eval("window.confirm = () => true; document.getElementById('website-migration-confirm').click()")
                wait_until(cdp, "document.body.dataset.busy !== 'true' && document.getElementById('website-migration-result').innerText.includes('DNS 切换与整站交接均已完成')", "auto DNS cutover transitions directly to completed")
                done_txt = cdp.eval("document.getElementById('website-migration-result').innerText")
                assert "HTTPS 域名证书自动续签" in done_txt and "DNSPod API" in done_txt and confirm_calls["count"] == 1, done_txt
                assert "DNS 已切换" in done_txt and "交接已完成" in done_txt, done_txt
                assert cdp.eval("document.querySelector('[data-mig-step=\"cutover\"]').classList.contains('is-done')")
                assert cdp.eval("document.getElementById('website-migration').hidden === true"), "hide verify button once completed cleanly"
                cdp.eval("showWebsiteMigration({...websiteMigration, handover: {ok: false}})")
                inc_txt = cdp.eval("document.getElementById('website-migration-result').innerText")
                assert "DNS 已切换" in inc_txt and "交接未完成" in inc_txt, inc_txt
                assert cdp.eval("document.querySelector('#website-migration-result .migration-done-box') === null"), "incomplete handover must not show green done box"
                # Error state restores button visibility
                cdp.eval("showWebsiteMigration({state: 'failed', phase: 'verification', error: '模拟核验失败', steps: []})")
                assert cdp.eval("document.getElementById('website-migration').hidden === false && document.getElementById('website-migration').textContent === '继续整站迁移'"), "show button again when migration fails"

                # Verify local host edit syncs metadata & reports sync success / sync error properly
                cdp.eval("document.querySelector('[data-view=\"hosts\"]').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'hosts'", "hosts view for local sync")
                cdp.eval("""(() => {
                    const dg = [...document.querySelectorAll('#hosts-list .host-card')].find(c => c.textContent.includes('美国洛杉矶'));
                    dg.querySelector('.host-more summary').click();
                    [...dg.querySelectorAll('.host-more button')].find(b => b.textContent === '编辑').click();
                })()""")
                wait_until(cdp, "document.getElementById('edit-host-dialog').open", "local edit host dialog open")
                cdp.eval("""(() => {
                    const f = document.getElementById('edit-host-form');
                    f.elements.name.value = '美国洛杉矶 200 Mbps';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!document.getElementById('edit-host-dialog').open && document.getElementById('notice').textContent.includes('已同步至公网网站清单')", "local sync success notice")

                cdp.eval("""(() => {
                    const dg = [...document.querySelectorAll('#hosts-list .host-card')].find(c => c.textContent.includes('美国洛杉矶 200 Mbps'));
                    dg.querySelector('.host-more summary').click();
                    [...dg.querySelectorAll('.host-more button')].find(b => b.textContent === '编辑').click();
                })()""")
                wait_until(cdp, "document.getElementById('edit-host-dialog').open", "local edit host dialog reopen")
                cdp.eval("""(() => {
                    const f = document.getElementById('edit-host-form');
                    f.elements.name.value = 'SyncFailTest';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!document.getElementById('edit-host-dialog').open && document.getElementById('notice').textContent.includes('同步至公网网站清单失败')", "local sync error notice")

                # Verify closable notice
                cdp.eval("notice('测试可关闭提示')")
                assert not cdp.eval("document.getElementById('notice').hidden") and cdp.eval("Boolean(document.querySelector('#notice .notice-close'))")
                cdp.eval("document.querySelector('#notice .notice-close').click()")
                assert cdp.eval("document.getElementById('notice').hidden === true")

                cdp.eval("document.querySelector('[data-view=\"settings\"]').click()")
                assert cdp.eval("document.querySelector('.radar-panel') === null && document.getElementById('radar-run-now') === null && document.getElementById('radar-test-push') === null"), "radar panel removed in local mode"

                for width in (320, 390, 1440):
                    cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
                    check_layout(cdp, "local-settings")
                cdp.eval("current.installed = true; availability(); window.confirm = () => false; document.querySelector('#sync-aaaa').click()")
                wait_until(cdp, "document.body.dataset.busy !== 'true'", "cancel AAAA")
                assert not dns_writes
                cdp.eval("window.confirm = () => true; document.querySelector('#sync-aaaa').click()")
                wait_until(cdp, "document.querySelector('[name=ipv6_endpoint]').value === 'v6.example.com'", "AAAA saved")
                assert len(dns_writes) == 1 and dns_writes[0]['target_ipv6'] == '2001:db8::42'
                # Multi-site post-cutover prioritization: Site B first in sites -> auto-selected & distinguished from old site_a
                enroll_sites[:] = ["site_b-2", "site_a"]
                cdp.eval("userChangedHost = false; detectEnrollmentSites()")
                wait_until(cdp, "document.getElementById('site-server-name').textContent === 'SyncFailTest'", "site server switches to active DNS primary host")
                assert cdp.eval("!document.getElementById('pending-handover').hidden")
                cdp.eval("document.querySelector('#pending-handover button').click()")
                wait_until(cdp, "document.body.dataset.busy !== 'true' && document.getElementById('pending-handover').hidden", "handover retry")
                assert confirm_calls["count"] == 2
                multi_site_ui = cdp.eval("""(() => {
                    const cards = [...document.querySelectorAll('#hosts-list .host-card')];
                    const dg = cards.find(c => c.textContent.includes('192.0.2.19'));
                    const ph = cards.find(c => c.textContent.includes('192.0.2.18'));
                    return {
                        dgPills: [...dg.querySelectorAll('.pill')].map(p => ({text: p.textContent, cls: p.className})),
                        dgText: dg.innerText,
                        dgButtons: [...dg.querySelectorAll('button')].map(b => b.textContent),
                        phPills: [...ph.querySelectorAll('.pill')].map(p => ({text: p.textContent, cls: p.className})),
                        phButtons: [...ph.querySelectorAll('button')].map(b => b.textContent),
                        migSource: document.getElementById('migration-source').textContent,
                        firstCardText: cards[0]?.textContent || '',
                        overviewFirstOpt: document.getElementById('overview-host-select')?.options?.[0]?.value || '',
                        settingsFirstOpt: document.getElementById('settings-host-select')?.options?.[0]?.value || '',
                        overviewHostName: document.getElementById('overview-host-name')?.textContent || '',
                        overviewHostRole: document.getElementById('overview-host-role')?.textContent || '',
                    };
                })()""")
                assert any(p["text"] == "网站服务器" and "ready" in p["cls"] for p in multi_site_ui["dgPills"]), multi_site_ui
                assert not any(p["text"] == "公网已授权" for p in multi_site_ui["dgPills"]), multi_site_ui
                assert "待验证" not in multi_site_ui["dgText"], multi_site_ui
                for bad_btn in ("重试网站授权", "重新验证网站授权", "撤销网站授权", "授权网站管理"):
                    assert bad_btn not in multi_site_ui["dgButtons"], multi_site_ui
                assert any(p["text"] == "旧网站（已迁出）" for p in multi_site_ui["phPills"]), multi_site_ui
                assert "授权网站管理" in multi_site_ui["phButtons"], multi_site_ui
                assert "SyncFailTest" in multi_site_ui["migSource"], multi_site_ui
                assert "192.0.2.19" in multi_site_ui["firstCardText"], multi_site_ui
                assert multi_site_ui["overviewFirstOpt"] == "site_b-2" and multi_site_ui["settingsFirstOpt"] == "site_b-2", multi_site_ui
                assert multi_site_ui["overviewHostName"] == "SyncFailTest" and multi_site_ui["overviewHostRole"] == "网站服务器", multi_site_ui

                # Transient unknown detection shows retry message (never "未检测到网站"), and Refresh triggers re-detection
                enroll_role["value"] = "unknown"
                enroll_sites[:] = []
                cdp.eval("detectEnrollmentSites()")
                wait_until(cdp, "document.getElementById('site-server-name').textContent === '检测异常（请刷新重试）'", "unknown detection displays clear retry label")
                enroll_role["value"] = "add"
                enroll_sites[:] = ["site_b-2", "site_a"]
                cdp.eval("document.getElementById('refresh').click()")
                wait_until(cdp, "document.body.dataset.busy !== 'true' && document.getElementById('site-server-name').textContent === 'SyncFailTest'", "refresh button re-detects active website server")

                cdp.eval("view('hosts'); showHostPane('inventory')")
                retire = """[...document.querySelectorAll('#hosts-list .host-card')]
                    .find(c => c.textContent.includes('203.0.113.50')).querySelectorAll('.host-more button')"""
                click = f"[...{retire}].find(b => b.textContent === '退役并清理').click()"
                offline = "[...document.querySelectorAll('#hosts-list button')].filter(b => b.textContent === '已销毁主机清理')"
                assert cdp.eval(f"{offline}.length === 1"), "no offline cleanup for detected websites"
                check_retirement_menu(cdp, 'local-retire', '已销毁主机清理')
                cdp.eval("window.confirm = () => false; " + click)
                assert not deletions and not cdp.eval("busy")
                cdp.eval("window.confirm = () => true; " + click)
                wait_until(cdp, "!busy && $('notice').textContent.includes('订阅依赖')", "subscription dependency blocks deletion")
                assert deletions == [{"op": "delete", "host_id": "new-vps"}]
                cdp.eval(click)
                wait_until(cdp, "!busy && $('notice').textContent.includes('撤销超时')", "timeout requires manual retry")
                assert len(deletions) == 2 and deletions[1] == deletions[0]
                retry = f"[...{retire}].find(b => b.textContent.includes('重试撤销')).click()"
                cdp.eval("window.prompt = () => null; " + retry)
                assert not cdp.eval("busy") and len(deletions) == 2
                reloaded = """!window.retiring && document.getElementById('main')?.dataset.activeView === 'hosts'
                    && document.getElementById('site-server-name')?.textContent === 'SyncFailTest' && !busy"""
                cdp.eval("window.retiring = true; window.prompt = () => '/mock/key'; " + retry)
                wait_until(cdp, reloaded, "successful retirement reloads the inventory")
                assert deletions[2] == {"op": "delete", "host_id": "new-vps", "verification_identity": "/mock/key"}
                assert cdp.eval("!$('hosts-list').textContent.includes('203.0.113.50')")
                enroll_sites[:] = ["site_b-2"]
                enroll_role["value"] = "unknown"
                cdp.eval("detectEnrollmentSites()")
                wait_until(cdp, f"enrollmentRole === 'unknown' && {offline}.length === 1", "explicit destroyed-host cleanup")
                destroyed = offline + "[0].click()"
                cdp.eval("window.confirm = () => false; window.prompt = () => '192.0.2.18'; " + destroyed)
                assert not cdp.eval("busy") and len(deletions) == 3
                cdp.eval("window.confirm = () => true; window.prompt = () => '192.0.2'; " + destroyed)
                assert not cdp.eval("busy") and len(deletions) == 3
                cdp.eval("window.retiring = true; window.prompt = () => '192.0.2.18'; " + destroyed)
                wait_until(cdp, reloaded, "destroyed-host cleanup reloads the inventory")
                assert deletions[3:] == [{"op": "delete", "host_id": "site_a", "destroyed_host": "192.0.2.18"}]
                assert cdp.eval("!$('hosts-list').textContent.includes('192.0.2.18')")
                cdp.eval("""window.confirm = () => true; window.prompt = () => null;
                    const fixture = {name:'接入记录', host:'192.0.2.19', port:22};
                    pendingEnrollments = [
                        {...fixture, journal:'pending'},
                        {...fixture, journal:'duplicate', registered_id:'site_b-2', has_verifier:true},
                        {...fixture, journal:'revoked', registered_id:'site_b-2', state:'revoked'}
                    ]; renderHosts();""")
                for width in (320, 390, 1440):
                    cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
                    check_layout(cdp, "pending-enrollments")
                assert cdp.eval("""[...$('pending-hosts').children].map(el =>
                    [...el.querySelectorAll('button')].map(b => b.textContent))""") == [
                        ['重连并保存主机', '核对并清理记录'], ['重连并清理重复记录'], ['清理已撤销记录']]
                cdp.eval("$('pending-hosts').firstElementChild.querySelectorAll('button')[1].click()")
                assert not cdp.eval("busy") and not recoveries
                cdp.eval("$('pending-hosts').lastElementChild.querySelector('button').click()")
                wait_until(cdp, "!busy && $('host-recovery').hidden", "revoked journal cleaned")
                assert recoveries == [{'op':'revoke_enrollment', 'journal':'revoked', 'registered_id':'site_b-2'}]
                # Check local mode geometry across views, settings tabs, light/dark themes, and 6 viewports with real long CJK host names
                local_orig_host_name = cdp.eval("websiteServerHost()?.name || ''")
                for long_host_name in ("美国洛杉矶 PrimaryVPS 1Gbps", "美国洛杉矶 StandbyVPS 三网优化"):
                    cdp.eval(f"""(() => {{
                        const h = websiteServerHost();
                        if (h) {{ h.name = {json.dumps(long_host_name)}; renderHosts(); }}
                    }})()""")
                    for theme in ("light", "dark"):
                        cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                        for width, height in ((1440, 900), (1280, 800), (1024, 768)):
                            cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False})
                            cdp.eval("view('overview');")
                            check_layout_geometry(cdp, f"local-longhost-{theme}", page_kind="console", width=width)
                cdp.eval("""(() => {
                    const h = websiteServerHost();
                    if (h) { h.name = '美国洛杉矶 PrimaryVPS 1Gbps'; renderHosts(); }
                })()""")
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width, height in ((1440, 900), (1280, 800), (1024, 768), (768, 1024), (390, 844), (320, 568)):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 640})
                        for v in ("overview", "users", "hosts", "migration"):
                            cdp.eval(f"view('{v}');")
                            if v == "hosts":
                                cdp.eval("showHostPane('inventory');")
                            check_layout_geometry(cdp, f"local-{v}-{theme}", page_kind="console", width=width)
                            if v == "overview" and width in (1280, 390, 320):
                                cdp.eval("document.getElementById('overview-auto-status').textContent = '自动刷新暂不可用（连接或网络异常），稍后将自动重试。';")
                                check_layout_geometry(cdp, f"local-overview-autostatus-{theme}", page_kind="console", width=width)
                                cdp.eval("document.getElementById('overview-auto-status').textContent = '';")
                        cdp.eval("view('settings');")
                        for stab in ("node", "portal", "routing", "billing"):
                            cdp.eval(f"setSettingsTab('{stab}');")
                            check_layout_geometry(cdp, f"local-settings-{stab}-{theme}", page_kind="console", width=width)
                if local_orig_host_name:
                    cdp.eval(f"""(() => {{
                        const h = websiteServerHost();
                        if (h) {{ h.name = {json.dumps(local_orig_host_name)}; renderHosts(); }}
                    }})()""")
                cdp.eval("delete document.documentElement.dataset.theme;")
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                print("LOCAL_BROWSER_VERIFICATION_OK")
            finally:
                server.shutdown()


def run_multi_host_usage_math(cdp, downloads):
    """Verify multi-VPS totals and the current subscription host's per-user readings."""
    with tempfile.TemporaryDirectory() as tmp:
        data_dir = Path(tmp)
        uid1, uid2, site_a_node, site_a_summary, site_b_node, _ = build_mock_hosts_and_nodes()
        site_a_node.pop("ipv6_endpoint", None)
        status_unavailable = False
        readonly_calls = []
        site_b_node["monitor_enabled"] = True
        site_b_node["users"][0]["usage"] = {
            "uplink": 1024 * 1024 * 5, "downlink": 1024 * 1024 * 25,
            "last_seen": int(time.time()), "online": 2,
            "today_total": 1024 * 1024 * 10, "last_24h_total": 1024 * 1024 * 20, "last_7d_total": 1024 * 1024 * 30,
        }
        site_b_node["users"].append({
            "id": "33333333-3333-4333-8333-333333333333",
            "name": "我的设备",
            "note": "",
            "enabled": True,
            "monitor": True,
            "subscription_token": "Z" * 43,
            "quota_gb": 0,
            "expires_at": None,
            "usage": {
                "uplink": 0, "downlink": 0, "last_seen": None, "online": 0,
                "today_total": 0, "last_24h_total": 0, "last_7d_total": 0,
            },
        })
        site_b_summary = {
            "all_time": {"uplink": 1024 * 1024 * 5, "downlink": 1024 * 1024 * 25, "total": 1024 * 1024 * 30},
            "today": {"uplink": 1024 * 1024 * 2, "downlink": 1024 * 1024 * 8, "total": 1024 * 1024 * 10},
            "last_24h": {"uplink": 1024 * 1024 * 4, "downlink": 1024 * 1024 * 16, "total": 1024 * 1024 * 20},
            "last_7d": {"uplink": 1024 * 1024 * 5, "downlink": 1024 * 1024 * 25, "total": 1024 * 1024 * 30},
            "online_total": 2,
            "series_24h": [{"key": "2026-12-02 14", "label": "14:00", "uplink": 1024 * 1024 * 4, "downlink": 1024 * 1024 * 16, "total": 1024 * 1024 * 20, "by_user": {uid1: {"uplink": 1024 * 1024 * 4, "downlink": 1024 * 1024 * 16, "total": 1024 * 1024 * 20}}}],
            "series_14d": [{"key": "2026-12-02", "label": "12-02", "uplink": 1024 * 1024 * 2, "downlink": 1024 * 1024 * 8, "total": 1024 * 1024 * 10, "by_user": {uid1: {"uplink": 1024 * 1024 * 2, "downlink": 1024 * 1024 * 8, "total": 1024 * 1024 * 10}}}],
        }
        hosts = [
            {"id": "site_a", "name": "美国西雅图 5000 Mbps", "host": "192.0.2.18", "port": 2222, "user": "root", "local": True},
            {"id": "site_b", "name": "美国洛杉矶 100 Mbps", "host": "192.0.2.19", "port": 22, "user": "root", "host_key_alias": "dg"},
        ]
        xray_check_latest_calls = []
        xray_check_error_once = [None]
        fail_tls_once = [False]
        delay_tls_once = [0.0]
        status_cert_override = [None]
        status_infra_override = [None]

        def fake_ssh(host, req):
            action = req.get("action")
            hid = host["id"]
            node = copy.deepcopy(site_a_node if hid == "site_a" else site_b_node)
            if action == "backup":
                return node
            if action == "subscription":
                return {"token": next(u["subscription_token"] for u in node["users"] if u["id"] == req["user_id"])}
            if action == "subscription_config":
                node["users"] = [u for u in node["users"] if u["subscription_token"] == req["token"]]
                return node
            if action in ("status", "status_readonly"):
                if action == "status_readonly":
                    readonly_calls.append(hid)
                    if hid == "site_b": raise ValueError("不支持的操作")
                if status_unavailable and hid == "site_b":
                    raise RuntimeError("usage status timeout")
                summary = copy.deepcopy(site_a_summary if hid == "site_a" else site_b_summary)
                for u in node["users"]:
                    u["has_subscription"] = bool(u.pop("subscription_token", None))
                node.pop("private_key", None)
                status_payload = {
                    "installed": True, "active": True, "os": "Debian 13", "uptime_seconds": 86400,
                    "memory_total": 1024**3, "memory_used": 256*1024**2, "disk_total": 10*1024**3, "disk_used": 2*1024**3,
                    "load": 0.05, "network": {"congestion_control": "bbr", "can_revert": False},
                    "xray_backup": {
                        "has_backup": bool(node.get("_backup_version") or (hid == "site_a")),
                        "backup_version": node.get("_backup_version") or ("v25.12.1" if hid == "site_a" else None),
                    },
                    "node": node, "usage_summary": summary,
                }
                if hid == "site_a":
                    if status_cert_override[0] is not None:
                        status_payload["cert"] = copy.deepcopy(status_cert_override[0])
                    if status_infra_override[0] is not None:
                        status_payload["infra"] = copy.deepcopy(status_infra_override[0])
                return status_payload
            if action == "set_automation_policy":
                target_node = site_a_node if hid == "site_a" else site_b_node
                if "auto_enforce_limits" in req:
                    target_node["auto_enforce_limits"] = bool(req["auto_enforce_limits"])
                if "monthly_auto_reset" in req:
                    target_node["monthly_auto_reset"] = bool(req["monthly_auto_reset"])
                if "monthly_reset_day" in req:
                    target_node["monthly_reset_day"] = int(req["monthly_reset_day"])
                if target_node.get("auto_enforce_limits"):
                    target_node["users"][0]["enforced_suspended"] = True
                    target_node["users"][0]["enforced_reason"] = "quota"
                else:
                    target_node["users"][0]["enforced_suspended"] = False
                    target_node["users"][0]["enforced_reason"] = ""
                res_st = fake_ssh(host, {"action": "status"})
                res_st["hot_reloaded"] = True
                return res_st
            if action == "online_ips":
                uid_q = req.get("user_id") or site_a_node["users"][0]["id"]
                return {
                    "supported": True,
                    "monitor_enabled": True,
                    "queried_at": int(time.time()),
                    "users": [{
                        "user_id": uid_q,
                        "name": site_a_node["users"][0]["name"],
                        "max_online_ips": 2,
                        "online_ip_count": 3,
                        "sharing_warning": True,
                        "monitor_enabled": True,
                        "ips": [
                            {"ip": "203.0.113.10", "last_seen": int(time.time()) - 5},
                            {"ip": "198.51.100.20", "last_seen": int(time.time()) - 12},
                            {"ip": "2001:db8::99", "last_seen": int(time.time()) - 25},
                        ],
                    }],
                }
            if action == "measurements":
                return {"measurements": [], "device_measurements": []}
            if action == "xray_version_info":
                target_node = site_a_node if hid == "site_a" else site_b_node
                cur_v = target_node.get("version") or "v26.1.1"
                bak_v = target_node.get("_backup_version") or "v25.12.1"
                check_latest = bool(req.get("check_latest"))
                xray_check_latest_calls.append(check_latest)
                err_msg = ""
                if check_latest and xray_check_error_once[0]:
                    err_msg = xray_check_error_once[0]
                    xray_check_error_once[0] = None
                return {
                    "current_version": cur_v,
                    "arch": "x86_64",
                    "has_backup": bool(bak_v),
                    "backup_version": bak_v,
                    "latest_version": "" if (not check_latest or err_msg) else "v26.2.0",
                    "latest_published_at": "" if (not check_latest or err_msg) else "2026-06-01T12:00:00Z",
                    "update_available": bool(check_latest and not err_msg and cur_v != "v26.2.0"),
                    "check_error": err_msg,
                }
            if action == "upgrade_xray":
                target_node = site_a_node if hid == "site_a" else site_b_node
                prev_v = target_node.get("version") or "v26.1.1"
                next_v = req.get("version") or "v26.2.0"
                target_node["_backup_version"] = prev_v
                target_node["version"] = next_v
                return {
                    "upgraded": True,
                    "rolled_back": False,
                    "previous_version": prev_v,
                    "current_version": next_v,
                    "has_backup": True,
                    "backup_version": prev_v,
                    "status": fake_ssh(host, {"action": "status"}),
                }
            if action == "rollback_xray":
                target_node = site_a_node if hid == "site_a" else site_b_node
                cur_v = target_node.get("version") or "v26.2.0"
                bak_v = target_node.get("_backup_version") or "v26.1.1"
                target_node["version"] = bak_v
                target_node["_backup_version"] = cur_v if cur_v != bak_v else ""
                return {
                    "rolled_back": True,
                    "previous_version": cur_v,
                    "current_version": bak_v,
                    "has_backup": bool(target_node["_backup_version"]),
                    "backup_version": target_node["_backup_version"],
                    "status": fake_ssh(host, {"action": "status"}),
                }
            if action == "set_outbound_routing":
                target_node = site_a_node if hid == "site_a" else site_b_node
                validated = app.remote.validate_outbound_routing(
                    req.get("outbound_routing") or {},
                    existing=target_node.get("_raw_outbound_routing"),
                )
                target_node["_raw_outbound_routing"] = validated
                target_node["outbound_routing"] = app.remote.sanitize_outbound_routing(validated)
                return fake_ssh(host, {"action": "status"})
            if action == "tls":
                if delay_tls_once[0] > 0:
                    d_sec = delay_tls_once[0]
                    delay_tls_once[0] = 0.0
                    time.sleep(d_sec)
                if fail_tls_once[0]:
                    fail_tls_once[0] = False
                    raise RuntimeError("模拟 TLS 握手超时")
                return {"tls": "TLSv1.3", "alpn": "h2"}
            if action == "logs":
                n_lines = int(req.get("lines", 50) or 50)
                lvl = str(req.get("level", "all") or "all").lower()
                kw = str(req.get("keyword", "") or "").strip().lower()
                sample = [
                    "2026-12-26T06:00:01+08:00 node xray[12345]: [Info] inbound reality ready <IP>",
                    "2026-12-26T06:00:02+08:00 node xray[12345]: [Warning] tls handshake slow <TARGET>",
                    "2026-12-26T06:00:03+08:00 node xray[12345]: [Error] failed auth token=<REDACTED>",
                ]
                out = []
                for ln in sample:
                    if lvl == "error" and "[Error]" not in ln:
                        continue
                    if lvl == "warn" and "[Warning]" not in ln and "[Error]" not in ln:
                        continue
                    if kw and kw not in ln.lower():
                        continue
                    out.append(ln)
                return {
                    "logs": "\n".join(out),
                    "total_lines": len(sample),
                    "matched_lines": len(out),
                    "lines": n_lines,
                    "level": lvl,
                    "keyword": req.get("keyword", ""),
                }
            return {}

        class LoopbackHostedHandler(hosted.HostedHandler):
            def trusted(self):
                return self.client_address[0] == "127.0.0.1"
            def valid_origin(self, origin):
                return origin is None or origin.startswith("http://127.0.0.1:")
            def send(self, status, body, content_type="application/json", extra_headers=None):
                if getattr(self, "set_cookie", None):
                    self.set_cookie = self.set_cookie.replace("; Secure", "")
                return super().send(status, body, content_type, extra_headers=extra_headers)

        with patch.object(app, "DATA", data_dir), \
                patch.object(hosted, "AUTH", data_dir / "admin.json"), \
                patch.object(hosted, "SESSIONS", {}), \
                patch.object(hosted, "ATTEMPTS", {}), \
                patch.object(hosted, "TOTP_ATTEMPTS", {}), \
                patch.object(hosted, "COOKIE", "vps_test_session"), \
                patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}), \
                patch.object(app, "probe", side_effect=lambda node, **kw: {
                    "exit_ip": hosts[1 if node["endpoint"] == site_b_node["endpoint"] else 0]["host"],
                    "exit_matches": True}), \
                patch.object(app, "ssh_run", side_effect=fake_ssh):
            app.save_hosts({"hosts": hosts})
            app.remote.atomic(data_dir / "admin.json", hosted.password_record("InitPass1234"))
            server = app.ThreadingHTTPServer(("127.0.0.1", 0), LoopbackHostedHandler)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                cdp.call("Page.navigate", {"url": f"{base}/panel/login"})
                wait_until(cdp, "document.getElementById('login-form')?.onsubmit", "login2")
                cdp.eval("""(() => {
                    const f = document.getElementById('login-form');
                    f.elements.username.value = 'admin';
                    f.elements.password.value = 'InitPass1234';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "location.pathname === '/panel/' && document.getElementById('users-list')?.children.length > 0", "panel2")
                cdp.eval("document.querySelector('[data-view=\"users\"]').click()")

                # Actual CLI create with a synthetic SSH fixture; no archive verifier is mocked.
                cipher = synthetic_cli_cipher(data_dir)
                good = base64.b64encode(cipher).decode()
                damaged = base64.b64encode(cipher[:-1] + bytes([cipher[-1] ^ 1])).decode()
                with patch.object(hosted, "ORIGIN", "https://example.test"), \
                        patch.object(hosted, "DISASTER_ATTEMPTS", {}):
                    cdp.eval("""(() => {
                      document.querySelector('[data-view=migration]').click();
                      window.syntheticResponses=[];
                      const original=XMLHttpRequest.prototype.send; window.syntheticOriginalSend=original;
                      XMLHttpRequest.prototype.send=function(...args) {
                        this.addEventListener('load', () => { if (this.responseURL.includes('/panel/api/disaster/verify')) window.syntheticResponses.push(this.responseText); });
                        return original.apply(this,args);
                      };
                    })()""")
                    def select_fixture(encoded):
                        cdp.eval("""(() => {
                          const data=Uint8Array.from(atob(%s), c => c.charCodeAt(0)), dt=new DataTransfer();
                          dt.items.add(new File([data], 'synthetic-fixture', {type:'application/octet-stream'}));
                          const input=document.getElementById('disaster-file'); input.files=dt.files;
                          input.dispatchEvent(new Event('change', {bubbles:true}));
                        })()""" % json.dumps(encoded))
                    def submit_fixture(admin, password):
                        cdp.eval("""(() => {
                          document.getElementById('disaster-admin').value=%s;
                          document.getElementById('disaster-passphrase').value=%s;
                          document.getElementById('disaster-verify-form').requestSubmit();
                        })()""" % (json.dumps(admin), json.dumps(password)))
                    def cleared():
                        return cdp.eval("!document.getElementById('disaster-admin').value && !document.getElementById('disaster-passphrase').value && !document.getElementById('disaster-verify').disabled")
                    # The shipped provider is absent and cannot be enabled by a request.
                    disaster_fail_closed = cdp.eval("""({
                      cryptoPill: document.getElementById('disaster-crypto-pill')?.textContent?.trim(),
                      exportBtnDisabled: document.getElementById('disaster-export-button').disabled,
                      exportAdminDisabled: document.getElementById('disaster-export-admin').disabled,
                      exportPassDisabled: document.getElementById('disaster-export-password').disabled,
                      exportText: document.getElementById('disaster-export-availability').textContent,
                      restoreText: document.getElementById('disaster-restore-availability').textContent,
                    })""")
                    assert disaster_fail_closed["cryptoPill"] == "AES-256-CBC + HMAC 认证加密", disaster_fail_closed
                    assert "GCM" not in disaster_fail_closed["cryptoPill"], disaster_fail_closed
                    assert (
                        disaster_fail_closed["exportBtnDisabled"]
                        and disaster_fail_closed["exportAdminDisabled"]
                        and disaster_fail_closed["exportPassDisabled"]
                    ), disaster_fail_closed
                    assert "backup_offsite.py --disaster" in disaster_fail_closed["exportText"], disaster_fail_closed
                    assert "在线恢复默认处于安全关闭态" in disaster_fail_closed["restoreText"], disaster_fail_closed
                    disabled = cdp.eval("""(async () => {
                      const r=await fetch('/panel/api/disaster/export', {method:'POST',headers:{'X-CSRF-Token':token}});
                      return r.status;
                    })()""")
                    assert disabled == 503, disabled
                    restore_disabled = cdp.eval("""(async () => {
                      const r=await fetch('/panel/api/disaster/restore', {method:'POST',headers:{'X-CSRF-Token':token}});
                      return r.status;
                    })()""")
                    assert restore_disabled == 503, restore_disabled
                    import backup_offsite
                    import disaster_archive
                    plaintext = backup_offsite.decrypt_bytes(data_dir / "synthetic-cipher", data_dir / "synthetic-password", require_authenticated=True)
                    with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r:gz") as tar:
                        fixture = {m.name: tar.extractfile(m).read() for m in tar if m.name != "meta/disaster.json"}
                    def synthetic_provider(password, domain):
                        sources = {name: (lambda data=data: data) for name, data in fixture.items()}
                        return disaster_archive.export_encrypted_archive(sources, {}, "x86_64", domain, password)
                    with patch.object(hosted, "_disaster_export_provider", return_value=synthetic_provider):
                        cdp.eval("refreshDisasterExportCapability()")
                        wait_until(
                            cdp,
                            "!document.getElementById('disaster-export-button').disabled && !document.getElementById('disaster-export-admin').disabled && !document.getElementById('disaster-export-password').disabled",
                            "synthetic export capability",
                        )
                        unsigned = cdp.eval("""(async () => {
                          const r=await fetch('/panel/api/disaster/export',{method:'POST',credentials:'omit'});
                          return r.status;
                        })()""")
                        assert unsigned == 401, unsigned
                        csrf_status = cdp.eval("""(async () => {
                          const r=await fetch('/panel/api/disaster/export',{method:'POST',headers:{'X-CSRF-Token':'wrong'}});
                          return r.status;
                        })()""")
                        assert csrf_status == 401, csrf_status
                        def export_post(admin):
                            return cdp.eval("""(async () => {
                              const r=await fetch('/panel/api/disaster/export',{method:'POST',headers:{
                                'X-CSRF-Token':token,'X-Admin-Password':btoa(%s),
                                'X-Archive-Password':btoa('synthetic-archive-password')}});
                              return r.status;
                            })()""" % json.dumps(admin))
                        assert [export_post('wrong') for _ in range(5)] == [401] * 5
                        assert export_post('InitPass1234') == 429
                        hosted.DISASTER_ATTEMPTS.clear()
                        assert hosted.DISASTER_LOCK.acquire(blocking=False)
                        try:
                            assert export_post('InitPass1234') == 429
                        finally:
                            hosted.DISASTER_LOCK.release()
                        cdp.eval("""(() => {
                          window.syntheticExportBlob=null; window.syntheticOldURL=URL.createObjectURL;
                          window.syntheticOldClick=HTMLAnchorElement.prototype.click;
                          URL.createObjectURL=function(blob) { window.syntheticExportBlob=blob; return window.syntheticOldURL.call(this,blob); };
                          HTMLAnchorElement.prototype.click=function() { this.download='synthetic-export'; return window.syntheticOldClick.call(this); };
                        })()""")
                        def submit_export():
                            cdp.eval("""(() => {
                              document.getElementById('disaster-export-admin').value='InitPass1234';
                              document.getElementById('disaster-export-password').value='synthetic-archive-password';
                              document.getElementById('disaster-export-form').requestSubmit();
                            })()""")
                        def assert_export_failed():
                            wait_until(cdp, "!document.getElementById('disaster-export-button').disabled && document.getElementById('disaster-export-status').textContent !== '正在生成并验真…'", "export rejected", timeout=30)
                            assert cdp.eval("window.syntheticExportBlob === null && !document.getElementById('disaster-export-admin').value && !document.getElementById('disaster-export-password').value")
                        original_verify = disaster_archive.verify_authenticated_archive
                        def truncate_after_verify(cipher, *args):
                            report = original_verify(cipher, *args)
                            cipher.truncate(1)
                            return report
                        with patch.object(disaster_archive, 'verify_authenticated_archive', side_effect=truncate_after_verify):
                            submit_export()
                            assert_export_failed()
                        assert hosted.DISASTER_LOCK.acquire(blocking=False)
                        hosted.DISASTER_LOCK.release()
                        # Exercise missing, oversized, short, and overlong declared lengths in Chrome.
                        for declared, actual in [('0', 1), ('104857601', 1), ('4', 2), ('2', 4), ('', 1)]:
                            cdp.eval("""(() => {
                              window.syntheticOldFetch=window.fetch;
                              window.fetch=(...args) => args[0] === '/panel/api/disaster/export'
                                ? Promise.resolve(new Response(new Uint8Array(%s), {status:200,headers:%s}))
                                : window.syntheticOldFetch(...args);
                            })()""" % (actual, json.dumps({'Content-Length': declared} if declared else {})))
                            submit_export()
                            assert_export_failed()
                            cdp.eval('window.fetch=window.syntheticOldFetch')
                        cdp.eval("""(() => {
                          document.getElementById('disaster-export-admin').value='InitPass1234';
                          document.getElementById('disaster-export-password').value='synthetic-archive-password';
                          document.getElementById('disaster-export-form').requestSubmit();
                        })()""")
                        wait_until(cdp, "window.syntheticExportBlob && !document.getElementById('disaster-export-button').disabled", "synthetic export download", timeout=30)
                        assert cdp.eval("!document.getElementById('disaster-export-admin').value && !document.getElementById('disaster-export-password').value")
                        exported = cdp.eval("""(async () => {
                          const b=new Uint8Array(await window.syntheticExportBlob.arrayBuffer());
                          return btoa(Array.from(b, x => String.fromCharCode(x)).join(''));
                        })()""")
                        downloaded = downloads / "synthetic-export"
                        deadline = time.monotonic() + 15
                        while not downloaded.exists() and time.monotonic() < deadline:
                            time.sleep(0.05)
                        assert downloaded.exists() and downloaded.read_bytes() == base64.b64decode(exported)
                        argv = ["backup_offsite.py", "verify", str(downloaded), "--passfile",
                                str(data_dir / "synthetic-password"), "--node-domain", "node.example.test", "--disaster"]
                        from contextlib import redirect_stdout
                        with patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()):
                            assert backup_offsite.main() == 0
                        cdp.eval("window.syntheticExportBlob=null")
                        with patch.object(hosted, "_disaster_export_provider", return_value=lambda *_: (_ for _ in ()).throw(ValueError("synthetic failure"))):
                            cdp.eval("""(() => {
                              document.getElementById('disaster-export-admin').value='InitPass1234';
                              document.getElementById('disaster-export-password').value='synthetic-archive-password';
                              document.getElementById('disaster-export-form').requestSubmit();
                            })()""")
                            wait_until(cdp, "document.getElementById('disaster-export-status').textContent.includes('失败') && !document.getElementById('disaster-export-button').disabled", "export failure")
                            assert cdp.eval("window.syntheticExportBlob === null && !document.getElementById('disaster-export-admin').value && !document.getElementById('disaster-export-password').value")
                        cdp.eval("URL.createObjectURL=window.syntheticOldURL; HTMLAnchorElement.prototype.click=window.syntheticOldClick")
                    select_fixture(good)
                    submit_fixture('InitPass1234', 'synthetic-archive-password')
                    wait_until(cdp, "!document.getElementById('disaster-preview').hidden && !document.getElementById('disaster-verify').disabled", "real disaster verification", timeout=20)
                    assert cleared()
                    assert '文件数' in cdp.eval("document.getElementById('disaster-preview').textContent")
                    select_fixture(good)
                    assert cdp.eval("document.getElementById('disaster-preview').hidden && !document.getElementById('disaster-preview').textContent")
                    submit_fixture('InitPass1234', 'synthetic-archive-password')
                    wait_until(cdp, "!document.getElementById('disaster-preview').hidden && !document.getElementById('disaster-verify').disabled", "real disaster second success", timeout=20)
                    submit_fixture('wrong-admin-password', 'synthetic-archive-password')
                    wait_until(cdp, "document.getElementById('disaster-status').textContent.includes('密码不正确') && !document.getElementById('disaster-verify').disabled", "wrong administrator password", timeout=20)
                    assert cleared() and cdp.eval("document.getElementById('disaster-preview').hidden")
                    submit_fixture('InitPass1234', 'wrong-archive-password')
                    assert cdp.eval("document.getElementById('disaster-preview').hidden && !document.getElementById('disaster-preview').textContent")
                    wait_until(cdp, "document.getElementById('disaster-status').textContent.includes('验证失败') && !document.getElementById('disaster-verify').disabled", "wrong archive password", timeout=20)
                    assert cleared()
                    select_fixture(damaged)
                    submit_fixture('InitPass1234', 'synthetic-archive-password')
                    wait_until(cdp, "document.getElementById('disaster-status').textContent.includes('验证失败') && !document.getElementById('disaster-verify').disabled", "tampered archive", timeout=20)
                    assert cleared() and cdp.eval("document.getElementById('disaster-preview').hidden")
                    select_fixture(good)
                    submit_fixture('InitPass1234', 'synthetic-archive-password')
                    wait_until(cdp, "!document.getElementById('disaster-preview').hidden && !document.getElementById('disaster-verify').disabled", "real disaster retry", timeout=20)
                    assert cleared()
                    assert cdp.eval("""!JSON.stringify(window.syntheticResponses).includes('SYNTHETIC_PRIVATE_MARKER') &&
                      !document.body.innerText.includes('SYNTHETIC_PRIVATE_MARKER') &&
                      !JSON.stringify(window.syntheticResponses).includes('synthetic-archive-password') &&
                      window.syntheticResponses.map(JSON.parse).filter(r => r.ok).every(r =>
                        Object.keys(r).sort().join(',') === 'data,ok' &&
                        Object.keys(r.data).sort().join(',') === 'captured_at_utc,member_count,verified')""")
                    for theme in ('light', 'dark'):
                        cdp.eval("document.documentElement.dataset.theme=" + json.dumps(theme))
                        for width in (320, 390, 1440):
                            cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 844, "deviceScaleFactor": 1, "mobile": width < 640})
                            check_layout(cdp, "disaster-upload-" + theme)
                            assert cdp.eval("""(() => {
                              const form=document.getElementById('disaster-verify-form');
                              return [form, ...form.querySelectorAll('input,button')].every(el =>
                                !el.clientWidth || el.scrollWidth <= el.clientWidth + 1);
                            })()"""), (theme, width)
                    cdp.call("Emulation.clearDeviceMetricsOverride")
                    hosted.DISASTER_ATTEMPTS.clear()
                    class SyntheticRestoreBackend:
                        def __init__(self): self.files = {}; self.fail = False; self.rollback_fail = False; self.calls = 0
                        def verify(self, source, digest, target, members): self.calls += 1; return target == 'synthetic-target'
                        def snapshot(self, target, members): return dict(self.files)
                        def verify_snapshot(self, snapshot, target, members): return snapshot == self.files
                        def _write(self, name, value): self.files[name] = value
                        def health(self, target): return not self.fail
                        def rollback(self, snapshot, target, members):
                            if self.rollback_fail: raise RuntimeError('synthetic rollback failure')
                            self.files = dict(snapshot)
                        def verify_rollback(self, snapshot, target, members): return snapshot == self.files
                    backend = SyntheticRestoreBackend()
                    with patch.object(hosted, '_disaster_restore_provider', return_value=('synthetic-target', backend)):
                        cdp.eval("refreshDisasterRestoreCapability()")
                        wait_until(
                            cdp,
                            "document.getElementById('disaster-restore-availability').textContent.includes('在线恢复已就绪') && document.getElementById('disaster-restore-availability').textContent.includes('synthetic-target')",
                            "synthetic restore capability notice",
                        )
                        def verify_for_restore():
                            select_fixture(exported)
                            submit_fixture('InitPass1234', 'synthetic-archive-password')
                            wait_until(cdp, "!document.getElementById('disaster-restore-panel').hidden && !document.getElementById('disaster-verify').disabled", 'restore verification', timeout=30)
                        def submit_restore(target='synthetic-target'):
                            cdp.eval("""(() => {
                              window.confirm=() => true;
                              document.getElementById('disaster-restore-target').value=%s;
                              document.getElementById('disaster-restore-admin').value='InitPass1234';
                              document.getElementById('disaster-restore-password').value='synthetic-archive-password';
                              document.getElementById('disaster-restore-form').requestSubmit();
                            })()""" % json.dumps(target))
                        verify_for_restore()
                        assert 'synthetic-target' in cdp.eval("document.getElementById('disaster-restore-scope').innerText")
                        submit_restore('wrong-target')
                        assert '不匹配' in cdp.eval("document.getElementById('disaster-restore-status').textContent") and not backend.files
                        wrong_target = cdp.eval("""(async () => {
                          const b=disasterRestoreBinding;
                          const r=await fetch('/panel/api/disaster/restore',{method:'POST',body:b.file,headers:{
                            'Content-Type':'application/octet-stream','X-CSRF-Token':token,
                            'X-Admin-Password':btoa('InitPass1234'),'X-Archive-Password':btoa('synthetic-archive-password'),
                            'X-Restore-Target':btoa('wrong-target'),'X-Restore-Ticket':b.ticket}});
                          return r.status;
                        })()""")
                        assert wrong_target == 400 and not backend.files
                        cdp.eval("window.syntheticCancelledBinding=disasterRestoreBinding; document.getElementById('disaster-restore-cancel').click()")
                        assert cdp.eval("document.getElementById('disaster-restore-panel').hidden && disasterRestoreBinding === null")
                        cancelled_replay = cdp.eval("""(async () => {
                          const b=window.syntheticCancelledBinding;
                          await fetch('/panel/api/disaster/restore-cancel',{method:'POST',headers:{'X-CSRF-Token':token,'X-Restore-Ticket':b.ticket}});
                          const r=await fetch('/panel/api/disaster/restore',{method:'POST',body:b.file,headers:{
                            'Content-Type':'application/octet-stream','X-CSRF-Token':token,
                            'X-Admin-Password':btoa('InitPass1234'),'X-Archive-Password':btoa('synthetic-archive-password'),
                            'X-Restore-Target':btoa('synthetic-target'),'X-Restore-Ticket':b.ticket}});
                          return r.status;
                        })()""")
                        assert cancelled_replay == 400 and not backend.files
                        verify_for_restore()
                        changed_archive = cdp.eval("""(async () => {
                          const b=disasterRestoreBinding, bytes=new Uint8Array(await b.file.arrayBuffer());
                          bytes[bytes.length-1] ^= 1;
                          const r=await fetch('/panel/api/disaster/restore',{method:'POST',body:bytes,headers:{
                            'Content-Type':'application/octet-stream','X-CSRF-Token':token,
                            'X-Admin-Password':btoa('InitPass1234'),'X-Archive-Password':btoa('synthetic-archive-password'),
                            'X-Restore-Target':btoa('synthetic-target'),'X-Restore-Ticket':b.ticket}});
                          return r.status;
                        })()""")
                        assert changed_archive == 400 and not backend.files
                        verify_for_restore()
                        cdp.eval("""(() => {
                          window.confirm=() => false;
                          document.getElementById('disaster-restore-target').value='synthetic-target';
                          document.getElementById('disaster-restore-admin').value='InitPass1234';
                          document.getElementById('disaster-restore-password').value='synthetic-archive-password';
                          document.getElementById('disaster-restore-form').requestSubmit();
                        })()""")
                        assert not backend.files and cdp.eval("disasterRestoreBinding !== null && !document.getElementById('disaster-restore-admin').value && !document.getElementById('disaster-restore-password').value")
                        submit_restore()
                        wait_until(cdp, "document.getElementById('disaster-restore-status').textContent.includes('恢复完成')", 'synthetic restore', timeout=30)
                        assert backend.files and cdp.eval("!document.getElementById('disaster-restore-admin').value && !document.getElementById('disaster-restore-password').value")
                        before = dict(backend.files)
                        backend.fail = True
                        verify_for_restore()
                        submit_restore()
                        wait_until(cdp, "document.getElementById('disaster-restore-status').textContent.includes('已回滚')", 'synthetic restore rollback', timeout=30)
                        assert backend.files == before
                        backend.rollback_fail = True
                        verify_for_restore()
                        submit_restore()
                        wait_until(cdp, "document.getElementById('disaster-restore-button').disabled && document.getElementById('disaster-restore-status').textContent.includes('回滚或回滚验真失败')", 'rollback failure', timeout=30)
                        assert cdp.eval("disasterRestoreBinding === null && !document.getElementById('disaster-restore-admin').value && !document.getElementById('disaster-restore-password').value && document.getElementById('disaster-restore-status').textContent.includes('检查目标') && !document.getElementById('disaster-restore-status').textContent.includes('已回滚')")
                        calls = backend.calls
                        cdp.eval("document.getElementById('disaster-restore-form').requestSubmit()")
                        assert backend.calls == calls
                        backend.rollback_fail = False; backend.fail = False
                        verify_for_restore()
                        old_ticket = cdp.eval('disasterRestoreBinding.ticket')
                        assert hosted.DISASTER_LOCK.acquire(blocking=False)
                        try:
                            submit_restore()
                            wait_until(cdp, "document.getElementById('disaster-restore-status').textContent.includes('已有灾备任务') && document.getElementById('disaster-restore-button').disabled && !document.getElementById('disaster-restore-cancel').disabled", 'busy restore', timeout=30)
                        finally: hosted.DISASTER_LOCK.release()
                        assert backend.calls == calls and cdp.eval("disasterRestoreBinding === null && !document.getElementById('disaster-restore-admin').value && !document.getElementById('disaster-restore-password').value")
                        assert all(binding['ticket'] != old_ticket for binding in hosted.DISASTER_RESTORE_TICKETS.values())
                        verify_for_restore()
                        submit_restore()
                        wait_until(cdp, "document.getElementById('disaster-restore-status').textContent.includes('恢复完成') && !document.getElementById('disaster-restore-cancel').disabled", 'restore retry after busy', timeout=30)
                        assert backend.calls == calls + 1
                        verify_for_restore()
                        cdp.eval("""(() => {
                          window.restoreOriginalFetch=window.fetch;
                          window.fetch=(url, options) => {
                            if (url !== '/panel/api/disaster/restore') return window.restoreOriginalFetch(url, options);
                            const controller=new AbortController();
                            const request=window.restoreOriginalFetch(url, {...options, signal:controller.signal});
                            controller.abort(); return request;
                          };
                        })()""")
                        submit_restore()
                        wait_until(cdp, "document.getElementById('disaster-restore-status').textContent.includes('结果未知') && document.getElementById('disaster-restore-button').disabled", 'interrupted restore upload', timeout=30)
                        assert cdp.eval("disasterRestoreBinding === null && !document.getElementById('disaster-restore-admin').value && !document.getElementById('disaster-restore-password').value && document.getElementById('disaster-restore-status').textContent.includes('人工核查')")
                        cdp.eval('window.fetch=window.restoreOriginalFetch')
                        verify_for_restore()
                        calls = backend.calls
                        submit_restore()
                        wait_until(cdp, "document.getElementById('disaster-restore-status').textContent.includes('恢复完成') && document.getElementById('disaster-restore-button').disabled", 'restore retry after interruption', timeout=30)
                        assert backend.calls == calls + 1
                    print('HOSTED_RESTORE_SYNTHETIC_OK')
                    cdp.eval("delete document.documentElement.dataset.theme; XMLHttpRequest.prototype.send=window.syntheticOriginalSend")
                print("DISASTER_UPLOAD_RETRY_UI_OK")

                # Automated overview readonly polling (10s TTL cache bypassed here because test compresses 30s timers to 0ms)
                with patch.object(app, "STATUS_READONLY_CACHE_TTL_SEC", 0):
                    refresh_test = cdp.eval("""(async () => {
                  const originalSet = window.setTimeout, originalClear = window.clearTimeout;
                  let callback = null, scheduled = 0;
                  window.setTimeout = (fn, delay) => { callback = fn; scheduled++; return 123; };
                  window.clearTimeout = () => {};
                  try {
                    view('overview');
                    const wrapOnOverview = !document.getElementById('overview-auto-refresh-wrap').hidden;
                    const sameActionBar = document.getElementById('overview-auto-refresh').closest('.page-title-actions') === document.getElementById('refresh').closest('.page-title-actions');
                    const clickRefresh = (sec) => document.querySelector(`#overview-auto-refresh [data-refresh-sec="${sec}"]`).click();
                    clickRefresh('30');
                    const stored = localStorage.getItem('overview-auto-refresh');
                    await callback();
                    const after = scheduled;
                    view('users');
                    const wrapHiddenOnUsers = document.getElementById('overview-auto-refresh-wrap').hidden;
                    const paused = autoRefreshTimer === null;
                    view('overview');
                    const resumed = scheduled === after + 1;
                    Object.defineProperty(document, 'visibilityState', {configurable: true, value: 'hidden'});
                    document.dispatchEvent(new Event('visibilitychange'));
                    const hiddenPaused = autoRefreshTimer === null;
                    delete document.visibilityState;
                    document.dispatchEvent(new Event('visibilitychange'));
                    const visibleResumed = autoRefreshTimer !== null;
                    selected = 'site_b'; await callback();
                    const oldNotice = document.getElementById('overview-auto-status').textContent;
                    const stoppedOnUnsupported = autoRefreshTimer === null;
                    // Verify stale-response epoch guard: advancing statusEpoch during in-flight readonly prevents stale render
                    selected = 'site_a';
                    clickRefresh('0');
                    const clearedOnOff = document.getElementById('overview-auto-status').textContent;
                    clickRefresh('30');
                    const origPerform = perform;
                    let renderedStale = false;
                    const origRender = renderStatus;
                    renderStatus = (...args) => { renderedStale = true; return origRender(...args); };
                    perform = async (act, ...rest) => {
                      if (act === 'status_readonly') {
                        statusEpoch++;
                        return origPerform(act, ...rest);
                      }
                      return origPerform(act, ...rest);
                    };
                    try { await callback(); } finally { perform = origPerform; renderStatus = origRender; }
                    clickRefresh('0');
                    return {stored, wrapOnOverview, sameActionBar, wrapHiddenOnUsers, paused, resumed, hiddenPaused, visibleResumed, oldNotice, stoppedOnUnsupported, clearedOnOff, renderedStale};
                  } finally { window.setTimeout = originalSet; window.clearTimeout = originalClear; }
                })()""")
                assert refresh_test["stored"] == "30" and all(refresh_test[k] for k in ("wrapOnOverview", "sameActionBar", "wrapHiddenOnUsers", "paused", "resumed", "hiddenPaused", "visibleResumed", "stoppedOnUnsupported")), refresh_test
                assert "尚未支持只读查询" in refresh_test["oldNotice"], refresh_test
                assert refresh_test["clearedOnOff"] == "" and refresh_test["renderedStale"] is False, refresh_test
                assert readonly_calls == ["site_a", "site_b", "site_a"], readonly_calls
                cdp.eval("document.querySelector('[data-view=users]').click()")
                print("OVERVIEW_READONLY_REFRESH_OK")

                # Automated WCAG AA contrast audit across console desktop (1440) and mobile (390) in light & dark modes
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                cdp.eval("view('overview'); notice('对比度检测提示', false, {persist: true});")
                check_theme_contrast(cdp, [
                    [".toolbar #breadcrumb", 4.5],
                    [".brand-icon", 4.5],
                    ["#overview-share", 4.5],
                    ["#refresh", 4.5],
                    ["#notice", 4.5],
                    [".theme-opt.is-active", 4.5],
                    [".theme-opt:not(.is-active)", 4.5],
                    [".site-host-caption", 4.5],
                    ["#site-server-name", 4.5],
                    ["#overview-auto-refresh .seg-btn.active", 4.5],
                    ["#overview-auto-refresh .seg-btn:not(.active)", 4.5],
                ], "console-overview-desktop")
                assert cdp.eval("document.querySelector('#disaster-center h2')?.textContent?.trim()") == "整站加密离机备份"
                cdp.eval("notice(''); view('migration');")
                check_theme_contrast(cdp, [
                    [".hosted-local-recommend p", 4.5],
                    ["#disaster-verify", 4.5],
                ], "console-migration-desktop")
                cdp.eval("view('users');")
                check_theme_contrast(cdp, [
                    ["#usage-unit-select .seg-btn.active", 4.5],
                    ["#usage-unit-select .seg-btn:not(.active)", 4.5],
                ], "console-usage-unit-seg")
                if cdp.eval("!document.getElementById('usage-scope-status').hidden"):
                    check_theme_contrast(cdp, [["#usage-scope-status", 4.5]], "console-usage-status")
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": True})
                check_theme_contrast(cdp, [
                    [".sidebar nav .nav-item.selected", 4.5],
                    [".sidebar nav .nav-item:not(.selected)", 4.5],
                ], "console-mobile-nav")
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                print("THEME_WCAG_CONTRAST_OK")

                cdp.eval("localStorage.setItem('veilport-theme', 'dark'); localStorage.setItem('overview-auto-refresh', '60')")
                cdp.call("Page.reload")
                wait_until(cdp, "document.getElementById('users-list')?.children.length > 0 && document.body.dataset.busy !== 'true'", "preferences reload")
                assert cdp.eval("document.documentElement.dataset.theme") == "dark"
                assert cdp.eval("document.getElementById('overview-auto-refresh').dataset.value") == "60"
                assert cdp.eval("document.querySelector('#overview-auto-refresh [data-refresh-sec=\"60\"]').getAttribute('aria-pressed')") == "true"
                # P1-1 regression: first-load overview (without calling view()) must have data-active-view="overview" and active timer
                first_load_refresh = cdp.eval("""(async () => {
                    const activeView = document.getElementById('main').dataset.activeView;
                    const timerScheduledOnReload = autoRefreshTimer !== null;
                    const originalSet = window.setTimeout, originalClear = window.clearTimeout;
                    let cb = null, delaySeen = 0;
                    window.setTimeout = (fn, d) => { cb = fn; delaySeen = d; return 456; };
                    window.clearTimeout = () => {};
                    try {
                        document.querySelector('#overview-auto-refresh [data-refresh-sec="30"]').click();
                        const scheduledOnChange = typeof cb === 'function' && delaySeen === 30000;
                        if (cb) await cb();
                        document.querySelector('#overview-auto-refresh [data-refresh-sec="0"]').click();
                        return {activeView, timerScheduledOnReload, scheduledOnChange};
                    } finally {
                        window.setTimeout = originalSet;
                        window.clearTimeout = originalClear;
                    }
                })()""")
                assert first_load_refresh == {
                    "activeView": "overview",
                    "timerScheduledOnReload": True,
                    "scheduledOnChange": True,
                }, first_load_refresh
                assert len(readonly_calls) == 4 and readonly_calls[-1] == "site_a", readonly_calls
                cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "light"}]})
                assert cdp.eval("getComputedStyle(document.documentElement).colorScheme") == "dark"
                cdp.eval("document.querySelector('[data-theme-switcher] [data-theme-value=\"system\"]').click()")
                wait_until(cdp, "getComputedStyle(document.documentElement).colorScheme === 'light'", "system light theme")
                cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "dark"}]})
                assert cdp.eval("getComputedStyle(document.documentElement).colorScheme") == "dark"
                cdp.eval("document.querySelector('[data-theme-switcher] [data-theme-value=\"light\"]').click()")
                assert cdp.eval("getComputedStyle(document.documentElement).colorScheme") == "light"
                cdp.call("Emulation.setEmulatedMedia", {"features": []})
                cdp.eval("(() => {document.querySelector('#overview-auto-refresh [data-refresh-sec=\"0\"]').click(); document.querySelector('[data-view=users]').click();})()")
                print("THEME_PREFERENCE_RELOAD_OK")

                # Theme changes use external scripts (tri-state segmented capsule buttons) and persist across navigation.
                theme = cdp.eval("""(() => {
                  const clickMode = (m) => document.querySelector(`[data-theme-switcher] [data-theme-value="${m}"]`).click();
                  clickMode('dark');
                  const dark = document.documentElement.dataset.theme;
                  const darkPressed = document.querySelector('[data-theme-switcher] [data-theme-value="dark"]').getAttribute('aria-pressed');
                  clickMode('light');
                  const light = document.documentElement.dataset.theme;
                  const lightPressed = document.querySelector('[data-theme-switcher] [data-theme-value="light"]').getAttribute('aria-pressed');
                  clickMode('system');
                  const sysPressed = document.querySelector('[data-theme-switcher] [data-theme-value="system"]').getAttribute('aria-pressed');
                  return {dark, darkPressed, light, lightPressed, system: document.documentElement.dataset.theme || '', sysPressed, stored: localStorage.getItem('veilport-theme')};
                })()""")
                assert theme == {
                    "dark": "dark", "darkPressed": "true",
                    "light": "light", "lightPressed": "true",
                    "system": "", "sysPressed": "true",
                    "stored": None,
                }, theme
                check_theme_focus_ring(cdp, "console")
                # Verify keyboard navigation across all 3 .seg-group controls + cross-tab storage & clear() sync
                seg_kb_and_storage = cdp.eval("""(() => {
                  const key = (el, k) => el.dispatchEvent(new KeyboardEvent('keydown', {key: k, bubbles: true, cancelable: true}));
                  // 1) #overview-auto-refresh keyboard navigation
                  view('overview');
                  const r0 = document.querySelector('#overview-auto-refresh [data-refresh-sec="0"]');
                  r0.focus(); key(r0, 'ArrowRight');
                  const rAfterRight = document.getElementById('overview-auto-refresh').dataset.value;
                  const rFocusRight = document.activeElement?.dataset?.refreshSec;
                  key(document.activeElement, 'End');
                  const rAfterEnd = document.getElementById('overview-auto-refresh').dataset.value;
                  key(document.activeElement, 'Home');
                  const rAfterHome = document.getElementById('overview-auto-refresh').dataset.value;
                  // Cross-tab storage sync + clear() (key === null) without redundant setItem writes
                  let setCalls = 0;
                  const origSet = Storage.prototype.setItem;
                  Storage.prototype.setItem = function(...a) { setCalls++; return origSet.apply(this, a); };
                  let rAfterStorage = '', rTimerOnStorage = false, rAfterClear = '', rTimerOnClear = true;
                  try {
                    window.dispatchEvent(new StorageEvent('storage', {key: 'overview-auto-refresh', newValue: '60'}));
                    rAfterStorage = document.getElementById('overview-auto-refresh').dataset.value;
                    rTimerOnStorage = autoRefreshTimer !== null;
                    localStorage.removeItem('overview-auto-refresh');
                    window.dispatchEvent(new StorageEvent('storage', {key: null}));
                    rAfterClear = document.getElementById('overview-auto-refresh').dataset.value;
                    rTimerOnClear = autoRefreshTimer !== null;
                  } finally { Storage.prototype.setItem = origSet; }

                  // 2) [data-usage-range] & #usage-unit-select keyboard navigation + traffic-unit clear() sync
                  view('users');
                  const rg0 = document.querySelector('[data-usage-range="24h"]');
                  rg0.focus(); key(rg0, 'ArrowRight');
                  const rangeAfterRight = usageRange;
                  const rangeFocusRight = document.activeElement?.dataset?.usageRange;
                  key(document.activeElement, 'ArrowLeft');
                  const rangeAfterLeft = usageRange;

                  const u0 = document.querySelector('#usage-unit-select [data-traffic-unit="auto"]');
                  u0.focus(); key(u0, 'ArrowRight');
                  const unitAfterRight = document.getElementById('usage-unit-select').dataset.value;
                  const unitFocusRight = document.activeElement?.dataset?.trafficUnit;
                  key(document.activeElement, 'End');
                  const unitAfterEnd = document.getElementById('usage-unit-select').dataset.value;
                  let unitSetCalls = 0;
                  Storage.prototype.setItem = function(...a) { unitSetCalls++; return origSet.apply(this, a); };
                  let unitAfterClear = '';
                  try {
                    localStorage.removeItem('vps-traffic-unit');
                    window.dispatchEvent(new StorageEvent('storage', {key: null}));
                    unitAfterClear = document.getElementById('usage-unit-select').dataset.value;
                  } finally { Storage.prototype.setItem = origSet; }
                  return {
                    rAfterRight, rFocusRight, rAfterEnd, rAfterHome,
                    setCalls, rAfterStorage, rTimerOnStorage, rAfterClear, rTimerOnClear,
                    rangeAfterRight, rangeFocusRight, rangeAfterLeft,
                    unitAfterRight, unitFocusRight, unitAfterEnd, unitSetCalls, unitAfterClear,
                  };
                })()""")
                assert seg_kb_and_storage == {
                    "rAfterRight": "30", "rFocusRight": "30", "rAfterEnd": "300", "rAfterHome": "0",
                    "setCalls": 0, "rAfterStorage": "60", "rTimerOnStorage": True, "rAfterClear": "0", "rTimerOnClear": False,
                    "rangeAfterRight": "14d", "rangeFocusRight": "14d", "rangeAfterLeft": "24h",
                    "unitAfterRight": "gib", "unitFocusRight": "gib", "unitAfterEnd": "gb",
                    "unitSetCalls": 0, "unitAfterClear": "auto",
                }, seg_kb_and_storage
                print("THEME_SELECTION_OK")

                # Verify zero-traffic ghost placeholder user '我的设备' does NOT appear
                opt_texts = cdp.eval("[...document.getElementById('usage-user-filter').options].map(o => o.textContent)")
                assert not any("我的设备" in t for t in opt_texts), opt_texts
                assert "我的设备" not in cdp.eval("document.getElementById('usage-breakdown').innerText")

                # 1. All hosts + all users = 70 + 30 = 100.0 MB, online = 3
                assert cdp.eval("document.getElementById('kpi-all-total').textContent") == "100.0 MB"
                assert "在线 3" in cdp.eval("document.getElementById('usage-online').textContent")

                # Synthetic daily buckets exercise the actual date controls and both tables.
                result = cdp.eval("""(() => {
                  const saved = JSON.parse(JSON.stringify(subscriptionSources));
                  const entries = subscriptionSources.usage_by_host;
                  const today = usageToday(), yesterday = usageShift(today, -1);
                  const coverage = start => ({coverage_known:true, min_date:start, intervals:[[Date.parse(start + 'T00:00:00+08:00') / 1000, Date.now() / 1000]], sample_max_gap:300, allocation_known_from:start, allocation_spans:[]});
                  entries.forEach((e, i) => {
                    const n = (i + 1) * 1048576;
                    const id = e.users[0].id;
                    e.usage_summary.series_daily = [{key: yesterday, label: yesterday.slice(5), uplink: n, downlink: n, total: 2*n, by_user: {[id]: {uplink:n, downlink:n, total:2*n}}}];
                    e.usage_summary.daily_retention = coverage(usageShift(today, -364));
                  });
                  const p = document.getElementById('usage-date-preset'); p.value = 'custom';
                  const a = document.getElementById('usage-start-date'), b = document.getElementById('usage-end-date');
                  a.value = yesterday; b.value = yesterday; a.dispatchEvent(new Event('change'));
                  const result = {card: document.getElementById('kpi-7d-total').textContent,
                    tables: [...document.querySelectorAll('#usage-breakdown table')].map(t => t.innerText),
                    rows: [...document.querySelectorAll('#usage-breakdown table')].map(t => [...t.querySelectorAll('tbody tr')].map(r => [...r.cells].map(c => c.textContent))),
                    chart: document.getElementById('usage-chart-detail').textContent,
                    points: document.querySelectorAll('#usage-chart .chart-col').length,
                    average: !!document.querySelector('#usage-chart .chart-average'),
                    selected: document.querySelector('[data-usage-range=selected]').getAttribute('aria-pressed')};
                  entries.forEach(e => { e.usage_summary.series_daily = []; e.usage_summary.daily_retention = coverage(today); });
                  a.value = yesterday; b.value = today; a.dispatchEvent(new Event('change'));
                  const cols = [...document.querySelectorAll('#usage-chart .chart-col')];
                  cols[0].dispatchEvent(new Event('focus')); result.missingTip = document.getElementById('usage-chart-detail').textContent;
                  cols[1].dispatchEvent(new Event('focus')); result.zeroTip = document.getElementById('usage-chart-detail').textContent;
                  result.missingMark = !!cols[0].querySelector('.chart-missing'); result.zeroMark = !!cols[1].querySelector('.chart-zero');
                  entries.forEach((e, i) => { const n=(i+1)*1048576, id=e.users[0].id; e.usage_summary.series_daily=[{key:yesterday,label:yesterday.slice(5),uplink:n,downlink:n,total:2*n,by_user:{[id]:{uplink:n,downlink:n,total:2*n}}}]; e.usage_summary.daily_retention=coverage(usageShift(today,-364)); });
                  a.value = yesterday; b.value = yesterday;
                  entries[1].usage_summary.daily_retention = {coverage_known: false, min_date: null, allocation_known_from:usageShift(today,-364), allocation_spans:[]};
                  renderUsageDashboard();
                  result.mixedCard = document.getElementById('kpi-7d-total').textContent;
                  result.mixedSub = document.getElementById('kpi-7d-sub').textContent;
                  result.mixedWarning = document.getElementById('usage-scope-status-text').textContent;
                  a.value = today; b.value = today; a.dispatchEvent(new Event('change'));
                  result.noRecord = document.getElementById('kpi-7d-total').textContent;
                  subscriptionSources = saved; p.value = '7'; usageRange = '24h'; renderUsageDashboard();
                  return result;
                })()""")
                assert result["card"] == "6.0 MB" and len(result["tables"]) == 2, result
                assert all("所选周期" in table and "近 30 天" in table for table in result["tables"]), result
                assert result["points"] == 1 and result["average"] and result["selected"] == "true", result
                assert result["missingMark"] and result["zeroMark"] and "无记录不代表零用量" in result["missingTip"] and "0 MB" in result["zeroTip"], result
                assert "6.0 MB" in result["chart"], result
                assert result["mixedCard"] == "≥ 6.0 MB" and "覆盖" in result["mixedSub"] and "不完整" in result["mixedSub"], result
                assert "采样覆盖起点未知" in result["mixedWarning"] and result["noRecord"] == "无记录", result
                assert [row[5:7] for row in result["rows"][0]] == [["2.0 MB", "2.0 MB"], ["4.0 MB", "4.0 MB"]], result
                assert [row[4:6] for row in result["rows"][1]] == [["6.0 MB", "6.0 MB"], ["0 MB", "0 MB"]], result
                checks = cdp.eval("""(() => {
                  const days = [];
                  for (let d = '2025-12-30'; d <= '2026-01-02'; d = usageShift(d, 1)) days.push(d);
                  const sample = Array.from({length: 91}, (_, i) => ({key: usageShift('2026-01-01', i), label: String(i), uplink: 1, downlink: 2, total: 3}));
                  const weeks = usageWeekly(sample);
                  return {days, weeks: weeks.length, total: usageSum(weeks).total,
                    warning: document.getElementById('usage-scope-status-text').textContent};
                })()""")
                assert checks["days"] == ["2025-12-30", "2025-12-31", "2026-01-01", "2026-01-02"], checks
                assert checks["weeks"] == 13 and checks["total"] == 273, checks
                assert "旧版节点" in checks["warning"], checks
                print("USAGE_DATE_SYNTHETIC_OK")

                # 2. Single host site_b + all users = 30.0 MB, online = 2
                cdp.eval("(() => { const s = document.getElementById('usage-host-filter'); s.value = 'site_b'; s.dispatchEvent(new Event('change')); })()")
                assert cdp.eval("document.getElementById('kpi-all-total').textContent") == "30.0 MB"
                assert "在线 2" in cdp.eval("document.getElementById('usage-online').textContent")

                # 3. All hosts + uid1 = 60 + 30 = 90.0 MB, online = 3, per-VPS rows show 60.0 MB and 30.0 MB
                cdp.eval("""(() => {
                    const h = document.getElementById('usage-host-filter'); h.value = 'all'; h.dispatchEvent(new Event('change'));
                    const u = document.getElementById('usage-user-filter'); u.value = '""" + uid1 + """'; u.dispatchEvent(new Event('change'));
                })()""")
                assert cdp.eval("document.getElementById('kpi-all-total').textContent") == "90.0 MB"
                rows = cdp.eval("[...document.querySelectorAll('#usage-breakdown tbody tr')].map(tr => tr.innerText)")
                assert len(rows) == 2 and "60.0 MB" in rows[0] and "30.0 MB" in rows[1], rows

                # 4. Single host site_b + uid1 = 30.0 MB, single row 30.0 MB & heading matches
                cdp.eval("(() => { const s = document.getElementById('usage-host-filter'); s.value = 'site_b'; s.dispatchEvent(new Event('change')); })()")
                assert cdp.eval("document.getElementById('kpi-all-total').textContent") == "30.0 MB"
                rows4 = cdp.eval("[...document.querySelectorAll('#usage-breakdown tbody tr')].map(tr => tr.innerText)")
                assert len(rows4) == 1 and "30.0 MB" in rows4[0], rows4
                heading4 = cdp.eval("document.querySelector('.usage-subtable-title').textContent")
                assert heading4 == "「我的」在「美国洛杉矶 100 Mbps」的流量明细", heading4
                print("MULTI_HOST_USAGE_MATH_OK")

                def switch_source(value):
                    wait_until(cdp, "!busy", "subscription controls enabled")
                    cdp.eval(f"""(() => {{
                        const select = document.querySelector('.user-server-select');
                        select.value = '{value}';
                        select.dispatchEvent(new Event('change'));
                    }})()""")
                    wait_until(cdp, f"!busy && document.querySelector('.user-server-select').value === '{value}'",
                               "subscription switched to " + value)

                def check_usage(total=None, recent=None, online=None, note=None):
                    row = cdp.eval("document.querySelector('.user-row').textContent")
                    cdp.eval("document.querySelector('#overview-share').click()")
                    picker = cdp.eval("document.querySelector('#pick-config-dialog[open] .pick-config-item').textContent")
                    cdp.eval("document.querySelector('.pick-config-item').click()")
                    wait_until(cdp, "!busy && document.querySelector('#share-dialog[open]')", "subscription diagnostics")
                    detail = cdp.eval("document.querySelector('#share-diag-summary').textContent")
                    cdp.eval("document.querySelector('#close-share').click()")
                    for text in (row, picker, detail):
                        if note:
                            assert note in text and " MB" not in text and "0 B" not in text, text
                        else:
                            assert f"{total}.0 MB" in text and f"近 24h {recent}.0 MB" in text, text
                    if note:
                        assert "设备在线" not in row and "清零" not in row and " 在线" not in picker and "在线 " not in detail
                    else:
                        assert f"{online} 设备在线" in row and f"{online} 在线" in picker and f"在线 {online} 设备" in detail

                switch_source("site_b")
                check_usage(30, 20, 2)
                site_b_node["users"][0]["usage"]["sample_ok"] = False
                cdp.eval("loadSubscriptionSources()")
                row = cdp.eval("document.querySelector('.user-row').textContent")
                assert "采样未完成" in row and "历史累计 30.0 MB" in row and "设备在线" not in row and "清零" not in row
                site_b_node["users"][0]["usage"].pop("sample_ok")
                site_b_node["monitor_enabled"] = False
                cdp.eval("loadSubscriptionSources()")
                check_usage(note="未开启流量监测")
                site_b_node["monitor_enabled"] = True
                status_unavailable = True
                cdp.eval("loadSubscriptionSources()")
                # Export may succeed after status collection failed. No stale source readings may reappear.
                status_unavailable = False
                check_usage(note="无法确认用量和在线状态")
                switch_source("inherit")
                check_usage(60, 25, 1)
                print("SUBSCRIPTION_USAGE_ROUTING_OK")

                # A personal route can stay pinned when its target becomes the default.
                cdp.eval("""(() => {
                    const user = subscriptionSources.configuration.node.users[0];
                    subscriptionSources.routes[user.id] = {source_id:'site_a', host_id:'site_a'};
                    renderConfiguration();
                })()""")
                assert cdp.eval("document.querySelector('.user-server-select').value") == "site_a"
                switch_source("inherit")

                # Exercise the UI without issuing destructive requests, including a missing source user.
                cdp.eval("""(() => {
                    const original = perform;
                    window.changes = [];
                    perform = async (op, args, hostId) => {
                        if (!['toggle_user','delete_user'].includes(op)) return original(op, args, hostId);
                        changes.push([op, args, hostId]);
                        return current;
                    };
                    window.confirm = () => true;
                    [...document.querySelector('.user-row').querySelectorAll('button')].find(b => b.textContent === '停用').click();
                })()""")
                wait_until(cdp, "!busy && changes.length === 1", "explicit disable")
                assert cdp.eval("changes[0]") == ["toggle_user", {"user_id":uid1,"enabled":False}, "site_a"]
                cdp.eval("""(() => {
                    const users = subscriptionSources.configuration.node.users;
                    subscriptionSources.routes[users[0].id] = {source_id:'site_a', host_id:'site_b', deleting:true};
                    renderConfiguration();
                    availability();
                })()""")
                assert cdp.eval("document.querySelector('.user-row').textContent.includes('重试删除')")
                assert not cdp.eval("Boolean(document.querySelector('.user-row').querySelector('.user-server-select'))")
                cdp.eval("subscriptionSources.configuration.node.users = []; renderConfiguration(); availability()")
                assert cdp.eval("document.querySelector('#overview-share').disabled")
                for width in (320, 390, 1440):
                    cdp.call("Emulation.setDeviceMetricsOverride", {"width":width, "height":844, "deviceScaleFactor":1, "mobile":width<640})
                    check_layout(cdp, "retry-delete")
                retry = "document.querySelector('#users-list .user-actions button').click()"
                cdp.eval("window.confirm = () => false; " + retry)
                assert cdp.eval("changes.length") == 1
                cdp.eval("window.confirm = () => true; " + retry)
                wait_until(cdp, "!busy && changes.length === 2", "retry deletion")
                assert cdp.eval("changes[1]") == ["delete_user", {"user_id":uid1}, "site_a"]
                assert not cdp.eval("document.querySelector('#users-list').innerText.includes('重试删除')")
                print("SUBSCRIPTION_REVOCATION_UI_OK")

                # Verify refactored speedtest UI: incomplete badge, source separation, dual-stack compare, 320/390/1440 layout
                cdp.eval("document.querySelector('[data-view=\"overview\"]').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'overview'", "overview for speed UI")
                cdp.eval("""(() => {
                    renderSpeed([
                        {
                            tested_at: Math.floor(Date.now() / 1000) - 600,
                            source: 'server', source_label: '服务器后台',
                            entry_family: 'ipv4', exit_ip: '198.51.100.10',
                            scope: '服务器后台经主入口（IPv4）到 Cloudflare',
                            tcp_connect_ms: 12, download_single_mbps: 185.2,
                            download_parallel_mbps: 420.5, upload_mbps: 140.1,
                            complete: true, incomplete_parts: [], congestion_control: 'bbr',
                        },
                        {
                            tested_at: Math.floor(Date.now() / 1000) - 60,
                            source: 'desktop', source_label: '管理电脑',
                            entry_family: 'ipv6', exit_ip: '2001:db8::10',
                            scope: '管理电脑经 IPv6 入口（IPv6）到 Cloudflare',
                            tcp_connect_ms: 19, download_single_mbps: 18.4,
                            download_parallel_mbps: 45.2, upload_mbps: 12.0,
                            complete: false, incomplete_parts: ['上传'], congestion_control: 'bbr',
                        },
                    ]);
                })()""")
                speed_detail = cdp.eval("document.getElementById('speed-detail').innerText")
                dual_cmp = cdp.eval("document.getElementById('speed-dual-compare').innerText")
                speed_hist = cdp.eval("document.getElementById('speed-history').innerText")
                assert "管理电脑" in speed_detail and "IPv6" in speed_detail and "不完整样本" in speed_detail, speed_detail
                assert "双栈分项对照" in dual_cmp and "IPv4" in dual_cmp and "IPv6" in dual_cmp, dual_cmp
                assert "服务器后台" in speed_hist and "完整" in speed_hist and "不完整" in speed_hist, speed_hist
                for width in (320, 390, 1440):
                    cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 844, "deviceScaleFactor": 1, "mobile": width < 640})
                    check_layout(cdp, "speed-dual-incomplete")
                print("SPEED_DIAGNOSTICS_UI_OK")

                # Verify all 5 P1 features end-to-end in real Chrome (light & dark themes + WCAG AA)
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                # 1) Speedtest history shows SNI, latency delta (+7), delete & clear buttons
                # 1) Speed history: same-family delta (IPv4 vs IPv6 must NOT cross-compare) & delta contrast
                assert "www.apple.com" in cdp.eval("""(() => {
                    renderSpeed([
                        {id:'m1', tested_at: Math.floor(Date.now()/1000)-900, host_name:'Host A', sni:'www.apple.com',
                         source:'server', source_label:'服务器后台', entry_family:'ipv4', exit_ip:'198.51.100.10',
                         tcp_connect_ms:12, download_single_mbps:180, download_parallel_mbps:400, upload_mbps:120, complete:true},
                        {id:'m_v6', tested_at: Math.floor(Date.now()/1000)-300, host_name:'Host A', sni:'www.apple.com',
                         source:'server', source_label:'服务器后台', entry_family:'ipv6', exit_ip:'2001:db8::10',
                         tcp_connect_ms:50, download_single_mbps:160, download_parallel_mbps:350, upload_mbps:100, complete:true},
                        {id:'m2', tested_at: Math.floor(Date.now()/1000)-60, host_name:'Host A', sni:'www.microsoft.com',
                         source:'server', source_label:'服务器后台', entry_family:'ipv4', exit_ip:'198.51.100.10',
                         tcp_connect_ms:19, download_single_mbps:170, download_parallel_mbps:380, upload_mbps:110, complete:true},
                        {id:'m3', tested_at: Math.floor(Date.now()/1000)-10, host_name:'Host A', sni:'www.microsoft.com',
                         source:'server', source_label:'服务器后台', entry_family:'ipv4', exit_ip:'198.51.100.10',
                         tcp_connect_ms:14, download_single_mbps:185, download_parallel_mbps:410, upload_mbps:125, complete:true},
                    ]);
                    return document.getElementById('speed-history').innerText;
                })()""")
                speed_txt = cdp.eval("document.getElementById('speed-history').innerText")
                assert "+7" in speed_txt and "-5" in speed_txt and "-31" not in speed_txt, speed_txt
                assert cdp.eval("Boolean(document.getElementById('speed-history-clear'))")
                check_theme_contrast(cdp, [
                    [".speed-delta.better", 4.5],
                    [".speed-delta.worse", 4.5],
                ], "p1-speed-delta")

                # 2) Settings: grouped tabs (node / portal / routing / billing) + SNI outside node-form (works even when not installed)
                cdp.eval("document.querySelector('[data-view=\"settings\"]').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'settings'", "settings view for P1/P2")
                cdp.eval("document.querySelector('[data-settings-tab=\"node\"]').click()")
                sni_audit = cdp.eval("""(() => {
                    const form = document.getElementById('node-form');
                    const input = document.getElementById('sni-candidate-input');
                    const addBtn = document.getElementById('sni-candidate-add');
                    const rmBtn = document.querySelector('#sni-candidates-list .chip-remove-btn');
                    const rect = rmBtn ? rmBtn.getBoundingClientRect() : {width: 0, height: 0};
                    return {
                        insideForm: form.contains(input) || form.contains(addBtn),
                        insideLabel: Boolean(addBtn.closest('label')),
                        rmWidth: Math.round(rect.width),
                        rmHeight: Math.round(rect.height),
                    };
                })()""")
                assert sni_audit["insideForm"] is False and sni_audit["insideLabel"] is False, sni_audit
                assert sni_audit["rmWidth"] >= 28 and sni_audit["rmHeight"] >= 28, sni_audit
                # Verify SNI pool stays enabled even when node-form is disabled (uninstalled host)
                assert cdp.eval("""(() => {
                    const prev = current;
                    current = Object.assign({}, prev || {}, {installed: false});
                    availability();
                    const ok = !document.getElementById('sni-candidate-input').disabled
                        && !document.getElementById('sni-candidate-add').disabled
                        && document.getElementById('node-sni-input').disabled;
                    current = prev;
                    availability();
                    return ok;
                })()""") is True

                cdp.eval("""(() => {
                    const inp = document.getElementById('sni-candidate-input');
                    inp.value = 'cdn.apple.com';
                    document.getElementById('sni-candidate-add').click();
                })()""")
                wait_until(cdp, "!busy && document.getElementById('sni-candidates-list').innerText.includes('cdn.apple.com')", "SNI candidate added")
                cdp.eval("document.querySelector('#sni-candidates-list .chip-btn[data-sni=\"cdn.apple.com\"]').click()")
                assert cdp.eval("document.getElementById('node-sni-input').value") == "cdn.apple.com"

                # Billing tab
                cdp.eval("document.querySelector('[data-settings-tab=\"billing\"]').click()")
                wait_until(cdp, "!document.getElementById('settings-panel-billing').hidden", "billing settings tab")
                cdp.eval("""(() => {
                    const f = document.getElementById('billing-plan-form');
                    f.elements.reset_day.value = '1';
                    f.elements.monthly_quota_gb.value = '0.1';
                    f.elements.monthly_cost.value = '9.99';
                    f.elements.currency.value = 'USD';
                    f.elements.warn_percent.value = '10';
                    f.elements.note.value = 'P1 套餐';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!busy && !document.getElementById('billing-plan-clear').hidden", "billing plan saved")

                # Phase 1: Node automation policy UI (auto_enforce_limits + monthly_auto_reset + billing day sync + hot-reload notice)
                cdp.eval("""(() => {
                    const f = document.getElementById('node-automation-form');
                    f.elements.monthly_reset_day.value = '15';
                    document.getElementById('automation-sync-billing-day').click();
                })()""")
                assert cdp.eval("document.querySelector('#node-automation-form input[name=\"monthly_reset_day\"]').value") == "1"
                cdp.eval("""(() => {
                    const f = document.getElementById('node-automation-form');
                    f.elements.auto_enforce_limits.checked = true;
                    f.elements.monthly_auto_reset.checked = true;
                    f.elements.monthly_reset_day.value = '15';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!busy && document.getElementById('notice').textContent.includes('已热更新生效')", "automation policy saved hot")
                assert cdp.eval("Boolean(current?.node?.auto_enforce_limits && current?.node?.monthly_auto_reset && current?.node?.monthly_reset_day === 15)") is True
                check_theme_contrast(cdp, [
                    ["#automation-reset-cycle-pill", 4.5],
                    [".automation-field-hint", 4.5],
                ], "phase1-automation-policy")

                # Verify enforced_suspended badge & Phase 2 on-demand Online IPs modal in Users view (light & dark WCAG AA >= 4.5)
                cdp.eval("document.querySelector('[data-view=\"users\"]').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'users' && document.getElementById('users-list').innerText.includes('已超额自动熔断')", "enforced_suspended badge rendered")
                check_theme_contrast(cdp, [
                    ["#users-list .tag-pill.off", 4.5],
                ], "phase1-enforced-badge")
                cdp.eval("""(() => {
                    const btn = [...document.querySelectorAll('#users-list button')].find(b => b.textContent.trim() === '在线 IP');
                    if (btn) btn.click();
                })()""")
                wait_until(cdp, "document.getElementById('online-ips-dialog').open && !document.getElementById('online-ips-warning').hidden && document.getElementById('online-ips-list').innerText.includes('203.0.113.10')", "online IPs modal with sharing warning")
                assert "疑似共享告警" in cdp.eval("document.getElementById('online-ips-warning').textContent")
                check_theme_contrast(cdp, [
                    ["#online-ips-warning", 4.5],
                    ["#online-ips-list .online-ip-addr", 4.5],
                ], "phase2-online-ips-dialog")
                cdp.eval("document.getElementById('done-online-ips').click()")
                wait_until(cdp, "!document.getElementById('online-ips-dialog').open", "online IPs modal closed")
                # Restore auto_enforce_limits to false before continuing to keep baseline users active
                cdp.eval("document.querySelector('[data-view=\"settings\"]').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'settings'", "back to settings")
                cdp.eval("document.querySelector('[data-settings-tab=\"billing\"]').click()")
                cdp.eval("""(() => {
                    const f = document.getElementById('node-automation-form');
                    f.elements.auto_enforce_limits.checked = false;
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!busy && current?.node?.auto_enforce_limits === false", "automation policy restored")

                # Phase 2: TOTP 2FA QR setup/enable, active sessions, audit log & hosted login 2FA expansion
                import totp_auth
                wait_until(cdp, "document.getElementById('sessions-list').innerText.includes('当前设备')", "active sessions rendered")
                wait_until(cdp, "document.getElementById('audit-log-list').children.length > 0", "audit log rendered")
                cdp.eval("""(() => {
                    const f = document.getElementById('totp-setup-form');
                    f.elements.password.value = 'InitPass1234';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!busy && !document.getElementById('totp-verify-box').hidden && document.getElementById('totp-manual-secret').textContent.trim().length >= 16", "totp setup QR rendered")
                assert cdp.eval("Boolean(document.querySelector('#totp-qr-code img, #totp-qr-code svg, #totp-qr-code canvas'))") is True
                # P2-5: Cancel clears manual secret & QR DOM, then re-open setup cleanly
                cdp.eval("document.getElementById('totp-cancel-setup').click()")
                wait_until(cdp, "document.getElementById('totp-verify-box').hidden && !document.getElementById('totp-setup-form').hidden", "totp cancel restored form")
                assert cdp.eval("document.getElementById('totp-manual-secret').textContent.trim()") == ""
                assert cdp.eval("document.getElementById('totp-qr-code').children.length") == 0
                cdp.eval("""(() => {
                    const f = document.getElementById('totp-setup-form');
                    f.elements.password.value = 'InitPass1234';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!busy && !document.getElementById('totp-verify-box').hidden && document.getElementById('totp-manual-secret').textContent.trim().length >= 16", "totp setup QR re-rendered")
                totp_secret = cdp.eval("document.getElementById('totp-manual-secret').textContent.trim()")
                totp_now_code = totp_auth.totp_code(totp_secret)
                cdp.eval(f"""(() => {{
                    const f = document.getElementById('totp-enable-form');
                    f.elements.password.value = 'InitPass1234';
                    f.elements.code.value = {json.dumps(totp_now_code)};
                    f.requestSubmit();
                }})()""")
                wait_until(cdp, "!busy && document.getElementById('totp-status-pill').textContent === '已启用' && document.querySelectorAll('#totp-recovery-list .totp-recovery-code').length === 8", "totp enabled with 8 recovery codes")
                rec_codes = cdp.eval("[...document.querySelectorAll('#totp-recovery-list .totp-recovery-code')].map(el => el.textContent.trim())")
                assert len(rec_codes) == 8
                cdp.eval("""(() => {
                    const sel = document.getElementById('audit-event-filter');
                    sel.value = 'totp';
                    sel.dispatchEvent(new Event('change'));
                })()""")
                wait_until(cdp, "document.getElementById('audit-log-list').innerText.includes('totp.enable')", "audit log filtered by totp")
                check_theme_contrast(cdp, [
                    ["#totp-status-pill", 4.5],
                    ["#totp-recovery-list .totp-recovery-code", 4.5],
                    ["#sessions-list .security-row-meta", 4.5],
                    ["#audit-log-list .audit-event-code", 4.5],
                ], "phase2-security-cards")
                # Reset audit filter
                cdp.eval("""(() => {
                    const sel = document.getElementById('audit-event-filter');
                    sel.value = '';
                    sel.dispatchEvent(new Event('change'));
                })()""")
                # Test login page 2FA dynamic expansion and recovery code login
                cdp.eval("document.getElementById('logout').click()")
                wait_until(cdp, "location.pathname === '/panel/login' && Boolean(document.getElementById('login-form')?.onsubmit)", "logged out to login for 2FA check")
                cdp.eval("""(() => {
                    const f = document.getElementById('login-form');
                    f.elements.username.value = 'admin';
                    f.elements.password.value = 'InitPass1234';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!document.getElementById('totp-field').hidden && !document.getElementById('login-error').hidden", "login 2FA input expanded")
                check_theme_contrast(cdp, [
                    ["#totp-field .totp-hint", 4.5],
                    ["#login-error", 4.5],
                ], "phase2-login-2fa")
                cdp.eval(f"""(() => {{
                    const f = document.getElementById('login-form');
                    f.elements.totp_code.value = {json.dumps(rec_codes[0])};
                    f.requestSubmit();
                }})()""")
                wait_until(cdp, "location.pathname === '/panel/' && document.getElementById('users-list')?.children.length > 0", "logged back in via 2FA recovery code")
                # Disable TOTP cleanly so downstream steps keep standard baseline
                totp_auth.disable(data_dir, rec_codes[1])
                cdp.eval("document.querySelector('[data-view=\"settings\"]').click()")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'settings'", "back to settings after 2FA login")

                # Routing & Alerts tab (P1 routing + P2-2 ntfy alert config & offline dry-run)
                cdp.eval("document.querySelector('[data-settings-tab=\"routing\"]').click()")
                wait_until(cdp, "!document.getElementById('settings-panel-routing').hidden", "routing settings tab")
                cdp.eval("""(() => {
                    const f = document.getElementById('routing-prefs-form');
                    f.elements.direct_domains.value = 'mybank.example.cn\\n*.corp.example.org';
                    f.elements.block_ads.checked = true;
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!busy && document.getElementById('routing-direct-count').textContent.includes('2 / 200')", "routing prefs saved")

                cdp.eval("""(() => {
                    const f = document.getElementById('alert-config-form');
                    f.elements.enabled.checked = true;
                    f.elements.server_url.value = 'https://notify.example.com';
                    f.elements.topic.value = 'vps_alerts-prod';
                    f.elements.auth_token.value = 'tk_browser_secret_4321';
                    f.elements.priority.value = '4';
                    f.elements.cooldown_minutes.value = '20';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!busy && document.getElementById('alert-token-status').textContent.includes('****4321')", "alert config saved redacted")
                assert "tk_browser_secret_4321" not in cdp.eval("document.getElementById('alert-config-card').innerText")
                assert cdp.eval("document.querySelector('#alert-config-form input[name=\"auth_token\"]').value") == ""

                cdp.eval("""(() => {
                    document.getElementById('alert-sim-scenario').value = 'quota_warn';
                    document.getElementById('alert-sim-btn').click();
                })()""")
                wait_until(cdp, "!busy && !document.getElementById('alert-sim-result').hidden", "alert offline dry-run completed")
                sim_text = cdp.eval("document.getElementById('alert-sim-result').textContent")
                assert "离线模拟演练（未向公网发送真实通知）" in sim_text, sim_text
                assert "Bearer ****4321" in sim_text and "tk_browser_secret_4321" not in sim_text, sim_text
                assert "流量超配额" in cdp.eval("document.getElementById('alert-sim-history').innerText")
                check_theme_contrast(cdp, [
                    ["#routing-direct-count", 4.5],
                    ["#alert-token-status", 4.5],
                    ["#alert-sim-result", 4.5],
                ], "p2-settings-routing-alerts")

                # Portal tab (P1 subscription_ui + P2-1 home_ui editor)
                cdp.eval("document.querySelector('[data-settings-tab=\"portal\"]').click()")
                wait_until(cdp, "!document.getElementById('settings-panel-portal').hidden", "portal settings tab")
                cdp.eval("""(() => {
                    const f = document.getElementById('sub-ui-form');
                    f.elements.brand_title.value = 'P1Brand';
                    f.elements.sub_note.value = '<img src=x onerror=alert(1)>自定义提示';
                    f.elements.invite_note.value = '欢迎加入';
                    f.elements.support_note.value = '客服微信';
                    f.elements.show_clash.checked = false;
                    f.elements.show_qrcode.checked = false;
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!busy && document.getElementById('sub-ui-preview').textContent.includes('【P1Brand】')", "sub UI saved")
                assert "欢迎加入" in cdp.eval("document.getElementById('sub-ui-preview').textContent")

                cdp.eval("""(() => {
                    const f = document.getElementById('home-ui-form');
                    f.elements.brand_name.value = 'VeilportLab';
                    f.elements.hero_title.value = 'Veilport Studio';
                    f.elements.hero_subtitle.value = '<img src=x onerror=alert(1)>安全副标题';
                    f.elements.bio.value = '独立运维与工具开发';
                    f.elements.footer_note.value = '自定义页脚';
                    f.elements.show_panel_entry.checked = false;
                    f.elements.show_vault_entry.checked = true;
                    f.elements.show_notify_entry.checked = true;
                    document.getElementById('home-link-add').click();
                    const row = document.querySelector('#home-custom-links-list .home-link-row');
                    row.querySelector('.home-link-label').value = '项目文档';
                    row.querySelector('.home-link-url').value = 'HTTPS://Docs.Example.COM/guide';
                    row.querySelector('.home-link-note').value = '公开技术文档';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "!busy && document.getElementById('home-ui-status-pill').textContent === '已自定义'", "home_ui saved")
                assert "VeilportLab" in cdp.eval("document.getElementById('home-ui-preview').textContent")
                # P2-2: #home-ui-reset requires confirmation; cancelling must preserve customized state
                assert cdp.eval("""(() => {
                    const origConfirm = window.confirm;
                    let prompted = 0;
                    window.confirm = () => { prompted += 1; return false; };
                    try {
                        document.getElementById('home-ui-reset').click();
                    } finally {
                        window.confirm = origConfirm;
                    }
                    return prompted === 1 && document.getElementById('home-ui-status-pill').textContent === '已自定义';
                })()""") is True
                check_theme_contrast(cdp, [
                    ["#sub-ui-preview", 4.5],
                    ["#home-ui-preview", 4.5],
                    ["#home-ui-status-pill", 4.5],
                ], "p2-settings-portal")
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width in (320, 390, 1440):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
                        check_layout(cdp, f"p2-settings-portal-{theme}")
                cdp.eval("document.querySelector('[data-settings-tab=\"routing\"]').click()")
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width in (320, 390, 1440):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
                        check_layout(cdp, f"p2-settings-routing-{theme}")
                cdp.eval("delete document.documentElement.dataset.theme;")

                # 3) Usage view: fixed quota basis across unit switch, hardware formatStorageBytes untouched,
                #    is-danger/is-warn & offline honest state, CSV formula guard + offline block
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                cdp.eval("""(() => {
                    document.querySelector('[data-view="users"]').click();
                    const hf = document.getElementById('usage-host-filter');
                    if (hf) { hf.value = 'all'; hf.dispatchEvent(new Event('change')); }
                    const uf = document.getElementById('usage-user-filter');
                    if (uf) { uf.value = 'all'; uf.dispatchEvent(new Event('change')); }
                })()""")
                wait_until(cdp, "document.getElementById('main').dataset.activeView === 'users'", "users view for P1")
                billing_text = cdp.eval("document.getElementById('usage-billing-card').innerText")
                assert "账单周期" in billing_text and "$9.99/月" in billing_text, billing_text
                # Check is-danger / is-warn billing alert contrast in light & dark themes
                if cdp.eval("Boolean(document.querySelector('#usage-billing-card .billing-alert'))"):
                    check_theme_contrast(cdp, [
                        ["#usage-billing-card .billing-alert", 4.5],
                    ], "p1-billing-alert")

                # Unit switch (segmented capsule buttons) must NOT change billing quota percentage or hardware memory/disk display
                mem_before = cdp.eval("document.getElementById('memory-value').textContent")
                cdp.eval("document.querySelector('#usage-unit-select [data-traffic-unit=\"gib\"]').click()")
                pct_gib = cdp.eval("document.querySelector('#usage-billing-card progress')?.value")
                assert cdp.eval("localStorage.getItem('vps-traffic-unit')") == "gib"
                assert cdp.eval("document.getElementById('usage-unit-select').dataset.value") == "gib"
                assert cdp.eval("document.querySelector('#usage-unit-select [data-traffic-unit=\"gib\"]').getAttribute('aria-pressed')") == "true"
                assert "GiB" in cdp.eval("document.getElementById('kpi-all-total').textContent")
                assert cdp.eval("document.getElementById('memory-value').textContent") == mem_before
                cdp.eval("document.querySelector('#usage-unit-select [data-traffic-unit=\"gb\"]').click()")
                pct_gb = cdp.eval("document.querySelector('#usage-billing-card progress')?.value")
                assert pct_gib == pct_gb, (pct_gib, pct_gb)
                assert cdp.eval("document.getElementById('usage-unit-select').dataset.value") == "gb"
                assert "GB" in cdp.eval("document.getElementById('kpi-all-total').textContent")
                assert cdp.eval("document.getElementById('memory-value').textContent") == mem_before

                # CSV formula injection guard incl. ZWSP / BOM / LF
                csv_sample = cdp.eval("buildUsageCsv([{key:'2026-03-01', uplink:10, downlink:20, total:30, display:'30', incomplete:false, uncertain:false}], {hostScope:'\\u200b=cmd|calc', userScope:'\\ufeff+1+1'})")
                assert csv_sample.startswith("\ufeff") and "'\u200b=cmd|calc" in csv_sample and "'\ufeff+1+1" in csv_sample, csv_sample
                cdp.eval("document.querySelector('#usage-unit-select [data-traffic-unit=\"auto\"]').click()")
                assert cdp.eval("document.getElementById('usage-unit-select').dataset.value") == "auto"

                check_theme_contrast(cdp, [
                    ["#usage-billing-card .billing-quota-title strong", 4.5],
                    ["#usage-billing-card .billing-quota-nums", 4.5],
                    ["#usage-export-csv", 4.5],
                ], "p1-users-billing")
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width in (320, 390, 1440):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
                        check_layout(cdp, f"p1-users-{theme}")

                # Comprehensive DOM BoundingBox geometry audit across all console views, settings tabs, 6 viewports x light/dark
                # Inject real long CJK host names to enforce full visibility (no premature ellipsis) and capsule consistency
                hosted_orig_host_name = cdp.eval("websiteServerHost()?.name || ''")
                for long_host_name in ("美国洛杉矶 PrimaryVPS 1Gbps", "美国洛杉矶 StandbyVPS 三网优化"):
                    cdp.eval(f"""(() => {{
                        const h = websiteServerHost();
                        if (h) {{ h.name = {json.dumps(long_host_name)}; renderHosts(); }}
                    }})()""")
                    for theme in ("light", "dark"):
                        cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                        for width, height in ((1440, 900), (1280, 800), (1024, 768)):
                            cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False})
                            cdp.eval("view('overview');")
                            check_layout_geometry(cdp, f"console-longhost-{theme}", page_kind="console", width=width)
                cdp.eval("""(() => {
                    const h = websiteServerHost();
                    if (h) { h.name = '美国洛杉矶 PrimaryVPS 1Gbps'; renderHosts(); }
                })()""")
                # Phase 3 Ops Tools browser regression: diagnostic logs filter, Xray upgrade/rollback, outbound routing & WARP redaction
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                cdp.eval("view('overview'); document.getElementById('view-logs').click();")
                wait_until(
                    cdp,
                    "!document.getElementById('diag-log-toolbar').hidden && document.getElementById('diag-output').textContent.includes('[Error]')",
                    "phase3 diag logs loaded",
                )
                diag_res = cdp.eval("""(async () => {
                    const waitIdle = async () => {
                        for (let i = 0; i < 60 && busy; i++) await new Promise(r => setTimeout(r, 25));
                    };
                    await waitIdle();
                    const key = (el, k) => el.dispatchEvent(new KeyboardEvent('keydown', {key: k, bubbles: true, cancelable: true}));
                    const l50 = document.querySelector('#log-lines-group [data-log-lines="50"]');
                    l50.focus(); key(l50, 'ArrowRight');
                    await new Promise(r => setTimeout(r, 40));
                    await waitIdle();
                    const linesAfterKey = document.getElementById('log-lines-group').dataset.value || '';
                    const errBtn = document.querySelector('#log-level-group [data-log-level="error"]');
                    errBtn.click();
                    await new Promise(r => setTimeout(r, 40));
                    await waitIdle();
                    const errText = document.getElementById('diag-output').textContent;
                    const metaText = document.getElementById('diag-log-meta').textContent;
                    document.getElementById('log-keyword-input').value = 'REDACTED';
                    document.getElementById('log-apply-btn').click();
                    await new Promise(r => setTimeout(r, 40));
                    await waitIdle();
                    const kwText = document.getElementById('diag-output').textContent;
                    const copyEnabledWithLogs = !document.getElementById('log-copy-btn').disabled;
                    // P1-4: empty logs disables copy button; #check-tls hides log toolbar
                    document.getElementById('log-keyword-input').value = 'NO_SUCH_MATCH_XYZ';
                    document.getElementById('log-apply-btn').click();
                    await new Promise(r => setTimeout(r, 40));
                    await waitIdle();
                    const copyDisabledOnEmpty = document.getElementById('log-copy-btn').disabled;
                    document.getElementById('check-tls').click();
                    await new Promise(r => setTimeout(r, 40));
                    await waitIdle();
                    const toolbarHiddenAfterTls = document.getElementById('diag-log-toolbar').hidden;
                    // Restore logs visible for contrast + geometry check
                    document.getElementById('log-keyword-input').value = 'REDACTED';
                    document.getElementById('view-logs').click();
                    await new Promise(r => setTimeout(r, 40));
                    await waitIdle();
                    return {linesAfterKey, errText, metaText, kwText, copyEnabledWithLogs, copyDisabledOnEmpty, toolbarHiddenAfterTls};
                })()""")
                assert diag_res["linesAfterKey"] == "100", diag_res
                assert "[Error]" in diag_res["errText"] and "[Info]" not in diag_res["errText"], diag_res
                assert "100" in diag_res["metaText"] and "匹配 1" in diag_res["metaText"], diag_res
                assert "REDACTED" in diag_res["kwText"] and "xray[12345]:" in diag_res["kwText"], diag_res
                assert diag_res["copyEnabledWithLogs"] is True, diag_res
                assert diag_res["copyDisabledOnEmpty"] is True, diag_res
                assert diag_res["toolbarHiddenAfterTls"] is True, diag_res
                check_theme_contrast(cdp, [
                    ["#log-lines-group .seg-btn.active", 4.5],
                    ["#log-lines-group .seg-btn:not(.active)", 4.5],
                    ["#log-level-group .seg-btn.active", 4.5],
                    ["#diag-log-meta", 4.5],
                ], "phase3-diag-logs")

                # P1-4: changeHost resets diagnostic log filter controls & clears meta/keyword/toolbar
                reset_on_host = cdp.eval("""(async () => {
                    const waitIdle = async () => {
                        for (let i = 0; i < 60 && busy; i++) await new Promise(r => setTimeout(r, 25));
                    };
                    changeHost('site_b', false);
                    await new Promise(r => setTimeout(r, 60));
                    await waitIdle();
                    const afterSwitch = {
                        lines: document.getElementById('log-lines-group').dataset.value,
                        level: document.getElementById('log-level-group').dataset.value,
                        kw: document.getElementById('log-keyword-input').value,
                        meta: document.getElementById('diag-log-meta').textContent,
                        toolbarHidden: document.getElementById('diag-log-toolbar').hidden,
                        copyDisabled: document.getElementById('log-copy-btn').disabled,
                    };
                    changeHost('site_a', false);
                    await new Promise(r => setTimeout(r, 60));
                    await waitIdle();
                    document.getElementById('view-logs').click();
                    await new Promise(r => setTimeout(r, 40));
                    await waitIdle();
                    return afterSwitch;
                })()""")
                assert reset_on_host == {
                    "lines": "50", "level": "all", "kw": "", "meta": "",
                    "toolbarHidden": True, "copyDisabled": True,
                }, reset_on_host

                # P1-1: Switching to settings->node immediately reflects xray.prev backup from status() BEFORE clicking check-latest
                cdp.eval("view('settings'); setSettingsTab('node');")
                pre_check_xray = cdp.eval("""({
                    bakText: document.getElementById('xray-backup-version').textContent,
                    rbDisabled: document.getElementById('xray-rollback-btn').disabled,
                })""")
                assert pre_check_xray["bakText"] == "v25.12.1" and pre_check_xray["rbDisabled"] is False, pre_check_xray

                # Phase 3: Xray core check, upgrade & rollback (with confirm + P1-2 swapped backup)
                cdp.eval("document.getElementById('xray-check-latest-btn').click();")
                wait_until(
                    cdp,
                    "document.getElementById('xray-latest-version').textContent.includes('v26.2.0')",
                    "phase3 xray latest checked",
                )
                xray_flow = cdp.eval("""(async () => {
                    const origConfirm = window.confirm;
                    let confirmCount = 0;
                    window.confirm = () => { confirmCount++; return true; };
                    try {
                        const pillBefore = document.getElementById('xray-update-pill').textContent;
                        document.getElementById('xray-upgrade-btn').click();
                        for (let i = 0; i < 40 && !document.getElementById('xray-current-version').textContent.includes('v26.2.0'); i++) {
                            await new Promise(r => setTimeout(r, 50));
                        }
                        const afterUp = document.getElementById('xray-current-version').textContent;
                        const bakAfterUp = document.getElementById('xray-backup-version').textContent;
                        document.getElementById('xray-rollback-btn').click();
                        for (let i = 0; i < 40 && document.getElementById('xray-current-version').textContent.includes('v26.2.0'); i++) {
                            await new Promise(r => setTimeout(r, 50));
                        }
                        const afterRb = document.getElementById('xray-current-version').textContent;
                        const bakAfterRb = document.getElementById('xray-backup-version').textContent;
                        return {confirmCount, pillBefore, afterUp, bakAfterUp, afterRb, bakAfterRb};
                    } finally {
                        window.confirm = origConfirm;
                    }
                })()""")
                assert xray_flow["confirmCount"] == 2, xray_flow
                assert "v26.2.0" in xray_flow["pillBefore"], xray_flow
                assert xray_flow["afterUp"] == "v26.2.0", xray_flow
                assert xray_flow["afterRb"] != "v26.2.0", xray_flow
                assert xray_flow["bakAfterRb"] == "v26.2.0", xray_flow
                check_theme_contrast(cdp, [
                    ["#xray-update-pill", 4.5],
                    ["#xray-current-version", 4.5],
                    ["#xray-upgrade-btn", 4.5],
                ], "phase3-xray-core")

                # Phase 3: Server outbound routing & WARP WireGuard redacted save
                wg_browser_key = base64.b64encode(bytes(range(20, 52))).decode("ascii")
                cdp.eval(f"""(() => {{
                    setSettingsTab('routing');
                    const f = document.getElementById('outbound-routing-form');
                    f.elements.ipv4_domains.value = 'openai.com\\nclaude.ai';
                    f.elements.warp_enabled.checked = true;
                    f.elements.warp_endpoint.value = 'engage.cloudflareclient.com:2408';
                    f.elements.warp_private_key.value = {json.dumps(wg_browser_key)};
                    f.elements.warp_addresses.value = '172.16.0.2/32';
                    f.elements.warp_reserved.value = '1,2,3';
                    f.elements.warp_mtu.value = '1280';
                    f.elements.warp_domains.value = 'netflix.com';
                    f.requestSubmit();
                }})()""")
                wait_until(
                    cdp,
                    "document.getElementById('warp-key-status').textContent.includes('已配置私钥') && !document.getElementById('outbound-routing-form').elements.warp_private_key.value",
                    "phase3 outbound routing saved",
                )
                warp_dom = cdp.eval(f"""({{
                    statusText: document.getElementById('warp-key-status').textContent,
                    keyInputVal: document.getElementById('outbound-routing-form').elements.warp_private_key.value,
                    ipv4Val: document.getElementById('outbound-routing-form').elements.ipv4_domains.value,
                    leakedInDom: document.body.innerText.includes({json.dumps(wg_browser_key)}),
                }})""")
                assert "****" + wg_browser_key[-4:] in warp_dom["statusText"], warp_dom
                assert warp_dom["keyInputVal"] == "", warp_dom
                assert "openai.com" in warp_dom["ipv4Val"] and "claude.ai" in warp_dom["ipv4Val"], warp_dom
                assert warp_dom["leakedInDom"] is False, warp_dom
                check_theme_contrast(cdp, [
                    ["#warp-key-status", 4.5],
                    ["#outbound-routing-form button[type=\"submit\"]", 4.5],
                ], "phase3-outbound-routing")
                print("PHASE3_OPS_TOOLS_UI_OK")

                # Stage 1 UX Pack E2E: Remember-Me 30d + restart, Remember last host, Users search/filter, Diagnostic health check
                # 1) Remember-Me checkbox default unchecked -> check & login -> simulated restart -> stays logged in + session badge
                cdp.eval("document.getElementById('logout').click()")
                wait_until(cdp, "location.pathname === '/panel/login' && Boolean(document.getElementById('remember'))", "login page for remember-me test")
                assert cdp.eval("document.getElementById('remember').checked === false"), "remember checkbox must default unchecked"
                check_theme_contrast(cdp, [
                    [".remember-option", 4.5],
                    [".remember-hint", 4.5],
                ], "stage1-login-remember")
                cdp.eval("""(() => {
                    const f = document.getElementById('login-form');
                    f.elements.username.value = 'admin';
                    f.elements.password.value = 'InitPass1234';
                    document.getElementById('remember').checked = true;
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "location.pathname === '/panel/' && typeof busy !== 'undefined' && !busy && document.getElementById('users-list')?.children.length > 0", "logged in with remember=true")
                assert (data_dir / "sessions.json").is_file(), "sessions.json must be written on remembered login"
                # Simulate process restart: reset in-memory SESSIONS + hydration marker and reload browser
                hosted.reset_sessions_cache()
                cdp.call("Page.reload", {"ignoreCache": True})
                wait_until(cdp, "location.pathname === '/panel/' && typeof busy !== 'undefined' && !busy && document.getElementById('users-list')?.children.length > 0", "remembered session survived restart reload")
                cdp.eval("view('settings'); setSettingsTab('billing');")
                wait_until(cdp, "document.getElementById('sessions-list').innerText.includes('已记住本机')", "remembered session badge rendered")
                sess_badge_text = cdp.eval("document.querySelector('#sessions-list .session-type-pill')?.textContent || ''")
                assert "已记住本机" in sess_badge_text, sess_badge_text
                check_theme_contrast(cdp, [
                    ["#sessions-list .session-type-pill", 4.5],
                ], "stage1-remembered-session-pill")

                # 2) Remember last selected host (veilport-selected-host) + deleted host fallback
                cdp.eval("view('overview'); changeHost('site_b', false);")
                wait_until(cdp, "!busy && selected === 'site_b'", "switched to site_b")
                assert cdp.eval("localStorage.getItem('veilport-selected-host')") == "site_b"
                cdp.call("Page.reload", {"ignoreCache": False})
                wait_until(cdp, "typeof busy !== 'undefined' && !busy && typeof selected !== 'undefined' && selected === 'site_b' && document.getElementById('overview-host-name')?.textContent.includes('洛杉矶')", "reloaded restored site_b")
                # Fallback when stored host ID no longer exists
                cdp.eval("localStorage.setItem('veilport-selected-host', 'deleted-host-id')")
                cdp.call("Page.reload", {"ignoreCache": False})
                wait_until(cdp, "typeof busy !== 'undefined' && !busy && typeof selected !== 'undefined' && selected === 'site_a' && localStorage.getItem('veilport-selected-host') === 'site_a'", "fallback to first host when saved host deleted")

                # 3) Users search (name & note), clear button, status seg-group + keyboard nav, empty state + reset, host switch reset
                orig_site_a_users = copy.deepcopy(site_a_node["users"])
                try:
                    site_a_node["users"].append({
                        "id": "33333333-3333-4333-8333-333333333333",
                        "name": "停用测试机",
                        "note": "人工停用备注",
                        "enabled": False,
                        "monitor": True,
                        "subscription_token": "E" * 43,
                        "quota_gb": 0,
                        "expires_at": None,
                        "usage": {"uplink": 0, "downlink": 0, "last_seen": None, "online": 0, "today_total": 0, "last_24h_total": 0, "last_7d_total": 0},
                    })
                    site_a_node["users"].append({
                        "id": "44444444-4444-4444-8444-444444444444",
                        "name": "熔断测试机",
                        "note": "超额自动熔断",
                        "enabled": True,
                        "enforced_suspended": True,
                        "enforced_reason": "quota",
                        "monitor": True,
                        "subscription_token": "F" * 43,
                        "quota_gb": 10,
                        "expires_at": None,
                        "usage": {"uplink": 0, "downlink": 0, "last_seen": None, "online": 0, "today_total": 0, "last_24h_total": 0, "last_7d_total": 0},
                    })
                    cdp.eval("refresh();")
                    wait_until(cdp, "!busy && (configurationStatus()?.node?.users || []).length === 4", "4 users loaded for filter test")
                    cdp.eval("view('users');")
                    wait_until(cdp, "document.getElementById('users-filter-count').textContent === '显示 4 / 4 位用户'", "users filter count 4/4")
                    uf_res = cdp.eval("""(() => {
                        const input = document.getElementById('user-search-input');
                        const clearBtn = document.getElementById('user-search-clear');
                        const setInput = (val) => {
                            input.value = val;
                            input.dispatchEvent(new Event('input', {bubbles: true}));
                        };
                        const key = (el, k) => el.dispatchEvent(new KeyboardEvent('keydown', {key: k, bubbles: true, cancelable: true}));
                        // Search by name
                        setInput('家人');
                        const byNameCount = document.getElementById('users-filter-count').textContent;
                        const clearVisible = !clearBtn.hidden;
                        // Search by note (case-insensitive)
                        setInput('主力机');
                        const byNoteText = document.getElementById('users-list').innerText;
                        // Clear button
                        clearBtn.click();
                        const afterClearCount = document.getElementById('users-filter-count').textContent;
                        const clearHidden = clearBtn.hidden;
                        // Status filter via keyboard navigation: all -> online -> disabled -> suspended -> Home(all)
                        const allBtn = document.querySelector('#user-status-filter [data-user-status="all"]');
                        allBtn.focus();
                        key(allBtn, 'ArrowRight');
                        const onlineVal = document.getElementById('user-status-filter').dataset.value;
                        const onlineCount = document.getElementById('users-filter-count').textContent;
                        const onlineBtn = document.querySelector('#user-status-filter [data-user-status="online"]');
                        key(onlineBtn, 'ArrowRight');
                        const disabledVal = document.getElementById('user-status-filter').dataset.value;
                        const disabledText = document.getElementById('users-list').innerText;
                        const disabledBtn = document.querySelector('#user-status-filter [data-user-status="disabled"]');
                        key(disabledBtn, 'ArrowRight');
                        const suspendedVal = document.getElementById('user-status-filter').dataset.value;
                        const suspendedText = document.getElementById('users-list').innerText;
                        const suspendedBtn = document.querySelector('#user-status-filter [data-user-status="suspended"]');
                        key(suspendedBtn, 'Home');
                        const homeVal = document.getElementById('user-status-filter').dataset.value;
                        // Empty state & reset button
                        setInput('NO_MATCH_USER_999');
                        const emptyText = document.getElementById('users-list').innerText;
                        document.getElementById('users-filter-reset').click();
                        const afterResetCount = document.getElementById('users-filter-count').textContent;
                        return {
                            byNameCount, clearVisible, byNoteText, afterClearCount, clearHidden,
                            onlineVal, onlineCount, disabledVal, disabledText, suspendedVal, suspendedText,
                            homeVal, emptyText, afterResetCount,
                        };
                    })()""")
                    assert uf_res["byNameCount"] == "显示 1 / 4 位用户" and uf_res["clearVisible"] is True, uf_res
                    assert "我的" in uf_res["byNoteText"] and "家人" not in uf_res["byNoteText"], uf_res
                    assert uf_res["afterClearCount"] == "显示 4 / 4 位用户" and uf_res["clearHidden"] is True, uf_res
                    assert uf_res["onlineVal"] == "online" and uf_res["onlineCount"] == "显示 1 / 4 位用户", uf_res
                    assert uf_res["disabledVal"] == "disabled" and "停用测试机" in uf_res["disabledText"] and "熔断测试机" not in uf_res["disabledText"], uf_res
                    assert uf_res["suspendedVal"] == "suspended" and "熔断测试机" in uf_res["suspendedText"] and "停用测试机" not in uf_res["suspendedText"], uf_res
                    assert uf_res["homeVal"] == "all", uf_res
                    assert "当前筛选条件下暂无匹配用户" in uf_res["emptyText"], uf_res
                    assert uf_res["afterResetCount"] == "显示 4 / 4 位用户", uf_res
                    check_theme_contrast(cdp, [
                        ["#user-status-filter .seg-btn.active", 4.5],
                        ["#user-status-filter .seg-btn:not(.active)", 4.5],
                        ["#users-filter-count", 4.5],
                    ], "stage1-users-filter")
                    # Host switch resets user filters
                    cdp.eval("""(() => {
                        const input = document.getElementById('user-search-input');
                        input.value = '我的';
                        input.dispatchEvent(new Event('input', {bubbles: true}));
                        document.querySelector('#user-status-filter [data-user-status="disabled"]').click();
                        changeHost('site_b', false);
                    })()""")
                    wait_until(cdp, "!busy && selected === 'site_b'", "host switched to verify user filter reset")
                    assert cdp.eval("document.getElementById('user-search-input').value") == ""
                    assert cdp.eval("document.getElementById('user-status-filter').dataset.value") == "all"
                finally:
                    site_a_node["users"] = orig_site_a_users
                    cdp.eval("changeHost('site_a', false);")
                    wait_until(cdp, "!busy && selected === 'site_a' && (configurationStatus()?.node?.users || []).length === 2", "restored site_a users")

                # 4) Diagnostic one-click comprehensive health check (5 dimensions, default check_latest=false + opt-in check_latest=true, partial failure tolerance, host switch clear)
                cdp.eval("view('overview');")
                assert cdp.eval("document.getElementById('diag-health-check-latest')?.checked === false"), "diag-health-check-latest must default to unchecked"
                xray_check_latest_calls.clear()
                cdp.eval("document.getElementById('diag-health-check-btn').click();")
                wait_until(
                    cdp,
                    "!document.getElementById('diag-health-report').hidden && document.querySelectorAll('#diag-health-report .diag-health-item').length === 5 && !document.getElementById('diag-health-check-btn').disabled",
                    "diag health check 5 dimensions rendered",
                )
                assert xray_check_latest_calls == [False], f"health check must default to check_latest=False: {xray_check_latest_calls}"
                hc_ok = cdp.eval("""({
                    keys: [...document.querySelectorAll('#diag-health-report .diag-health-item')].map(el => el.dataset.healthKey),
                    headText: document.querySelector('#diag-health-report .diag-health-head').innerText,
                    logToolbarHidden: document.getElementById('diag-log-toolbar').hidden,
                })""")
                assert hc_ok["keys"] == ["services", "tls", "cert", "xray", "resources"], hc_ok
                assert "全面体检报告" in hc_ok["headText"] and "全部正常" in hc_ok["headText"], hc_ok
                assert hc_ok["logToolbarHidden"] is True, hc_ok
                check_theme_contrast(cdp, [
                    [".diag-health-opt-label", 4.5],
                    ["#diag-health-report .diag-health-title strong", 4.5],
                    ["#diag-health-report .diag-health-meta", 4.5],
                    ["#diag-health-report .diag-health-summary", 4.5],
                    ["#diag-health-report .diag-health-detail", 4.5],
                    ["#diag-health-report .pill", 4.5],
                ], "stage1-diag-health-report")

                # Opt-in check_latest=True: detects available update (warn), up-to-date (ok), and network error (warn)
                orig_site_a_ver = site_a_node.get("version")
                try:
                    site_a_node["version"] = "v26.1.1"
                    xray_check_latest_calls.clear()
                    cdp.eval("document.getElementById('diag-health-check-latest').checked = true; document.getElementById('diag-health-check-btn').click();")
                    wait_until(
                        cdp,
                        "!document.getElementById('diag-health-check-btn').disabled && document.querySelector('#diag-health-report [data-health-key=\"xray\"]')?.dataset.healthLevel === 'warn'",
                        "diag health opt-in update available rendered",
                    )
                    assert xray_check_latest_calls == [True], f"opt-in check_latest must pass True: {xray_check_latest_calls}"
                    hc_upd = cdp.eval("""({
                        head: document.querySelector('#diag-health-report .diag-health-head').innerText,
                        summary: document.querySelector('#diag-health-report [data-health-key="xray"] .diag-health-summary').textContent,
                        detail: document.querySelector('#diag-health-report [data-health-key="xray"] .diag-health-detail').textContent,
                    })""")
                    assert "存在关注项" in hc_upd["head"] and "可升级 v26.2.0" in hc_upd["summary"] and "节点与 SNI" in hc_upd["detail"], hc_upd

                    # Already on latest version stays ok
                    site_a_node["version"] = "v26.2.0"
                    xray_check_latest_calls.clear()
                    cdp.eval("document.getElementById('diag-health-check-btn').click();")
                    wait_until(
                        cdp,
                        "!document.getElementById('diag-health-check-btn').disabled && document.querySelector('#diag-health-report [data-health-key=\"xray\"]')?.dataset.healthLevel === 'ok'",
                        "diag health opt-in already latest rendered",
                    )
                    assert xray_check_latest_calls == [True], xray_check_latest_calls
                    hc_cur = cdp.eval("""({
                        summary: document.querySelector('#diag-health-report [data-health-key="xray"] .diag-health-summary').textContent,
                        detail: document.querySelector('#diag-health-report [data-health-key="xray"] .diag-health-detail').textContent,
                    })""")
                    assert "已是最新" in hc_cur["summary"] and "v26.2.0" in hc_cur["detail"], hc_cur

                    # Network error on latest check escalates xray item to warn without failing other 4 items
                    xray_check_error_once[0] = "无法查询最新版本：GitHub API 限流"
                    xray_check_latest_calls.clear()
                    cdp.eval("document.getElementById('diag-health-check-btn').click();")
                    wait_until(
                        cdp,
                        "!document.getElementById('diag-health-check-btn').disabled && document.querySelector('#diag-health-report [data-health-key=\"xray\"]')?.dataset.healthLevel === 'warn'",
                        "diag health opt-in check error rendered",
                    )
                    assert xray_check_latest_calls == [True], xray_check_latest_calls
                    hc_xerr = cdp.eval("""({
                        summary: document.querySelector('#diag-health-report [data-health-key="xray"] .diag-health-summary').textContent,
                        detail: document.querySelector('#diag-health-report [data-health-key="xray"] .diag-health-detail').textContent,
                        svcLevel: document.querySelector('#diag-health-report [data-health-key="services"]').dataset.healthLevel,
                    })""")
                    assert "最新版检查失败" in hc_xerr["summary"] and "GitHub API 限流" in hc_xerr["detail"] and hc_xerr["svcLevel"] == "ok", hc_xerr
                finally:
                    site_a_node["version"] = orig_site_a_ver
                    xray_check_error_once[0] = None
                    cdp.eval("document.getElementById('diag-health-check-latest').checked = false;")

                # Partial failure tolerance: TLS fails while other 4 items still render cleanly
                fail_tls_once[0] = True
                cdp.eval("document.getElementById('diag-health-check-btn').click();")
                wait_until(
                    cdp,
                    "!document.getElementById('diag-health-check-btn').disabled && document.querySelector('#diag-health-report [data-health-key=\"tls\"]')?.dataset.healthLevel === 'error'",
                    "diag health partial failure rendered",
                )
                hc_fail = cdp.eval("""({
                    count: document.querySelectorAll('#diag-health-report .diag-health-item').length,
                    headText: document.querySelector('#diag-health-report .diag-health-head').innerText,
                    tlsDetail: document.querySelector('#diag-health-report [data-health-key="tls"] .diag-health-detail').textContent,
                    svcLevel: document.querySelector('#diag-health-report [data-health-key="services"]').dataset.healthLevel,
                })""")
                assert hc_fail["count"] == 5 and "发现异常" in hc_fail["headText"], hc_fail
                assert "模拟 TLS 握手超时" in hc_fail["tlsDetail"] and hc_fail["svcLevel"] == "ok", hc_fail
                check_theme_contrast(cdp, [
                    ["#diag-health-report .pill.danger", 4.5],
                ], "stage1-diag-health-error-pill")

                # P1-2: Multi-cert aggregation (main 60d + vault 3d + ntfy 20d -> error with shortest 3d, no contradiction)
                try:
                    status_cert_override[0] = {"days_left": 60}
                    status_infra_override[0] = {
                        "present": True,
                        "active": True,
                        "docker_active": True,
                        "mode": "nginx",
                        "vault_domain": "vault.example.com",
                        "vault_cert": {"days_left": 3, "source": "certbot"},
                        "domains": [
                            {"name": "vault", "domain": "vault.example.com", "cert": {"days_left": 3}},
                            {"name": "ntfy", "domain": "notify.example.com", "cert": {"days_left": 20}},
                        ],
                        "containers": [],
                        "backup_timer_active": True,
                        "certbot_timer_active": True,
                    }
                    app._STATUS_READONLY_CACHE.clear()
                    cdp.eval("document.getElementById('diag-health-check-btn').click();")
                    wait_until(
                        cdp,
                        "!document.getElementById('diag-health-check-btn').disabled && document.querySelector('#diag-health-report [data-health-key=\"cert\"]')?.dataset.healthLevel === 'error'",
                        "multi-cert shortest expiry rendered",
                    )
                    mc_res = cdp.eval("""({
                        head: document.querySelector('#diag-health-report .diag-health-head').innerText,
                        summary: document.querySelector('#diag-health-report [data-health-key="cert"] .diag-health-summary').textContent,
                        detail: document.querySelector('#diag-health-report [data-health-key="cert"] .diag-health-detail').textContent,
                    })""")
                    assert "发现异常" in mc_res["head"], mc_res
                    assert "最短剩余 3 天" in mc_res["summary"] and "共 3 张" in mc_res["summary"], mc_res
                    assert "主站：剩余 60 天" in mc_res["detail"] and "密码库 (vault.example.com)：剩余 3 天" in mc_res["detail"] and "notify.example.com：剩余 20 天" in mc_res["detail"], mc_res

                    # P1-2: No main site cert, but managed app cert exists (15d -> warn)
                    status_cert_override[0] = None
                    status_infra_override[0] = {
                        "present": True,
                        "active": True,
                        "docker_active": True,
                        "mode": "nginx",
                        "vault_domain": "",
                        "vault_cert": None,
                        "domains": [
                            {"name": "ntfy", "domain": "notify.example.com", "cert": {"days_left": 15}},
                        ],
                        "containers": [],
                        "backup_timer_active": True,
                        "certbot_timer_active": True,
                    }
                    app._STATUS_READONLY_CACHE.clear()
                    cdp.eval("document.getElementById('diag-health-check-btn').click();")
                    wait_until(
                        cdp,
                        "!document.getElementById('diag-health-check-btn').disabled && document.querySelector('#diag-health-report [data-health-key=\"cert\"]')?.dataset.healthLevel === 'warn'",
                        "managed-app-only cert rendered",
                    )
                    app_cert_res = cdp.eval("""({
                        summary: document.querySelector('#diag-health-report [data-health-key="cert"] .diag-health-summary').textContent,
                        detail: document.querySelector('#diag-health-report [data-health-key="cert"] .diag-health-detail').textContent,
                    })""")
                    assert "剩余 15 天（ntfy）" in app_cert_res["summary"], app_cert_res
                    assert "notify.example.com：剩余 15 天" in app_cert_res["detail"], app_cert_res
                finally:
                    status_cert_override[0] = None
                    status_infra_override[0] = None
                    app._STATUS_READONLY_CACHE.clear()

                # P1-1 & P2-4: In-flight health check cancelled cleanly by #view-logs (no stale overwrite, Chinese ellipsis shown)
                delay_tls_once[0] = 0.6
                race_res = cdp.eval("""(async () => {
                    document.getElementById('diag-health-check-btn').click();
                    const loadingBtnText = document.getElementById('diag-health-check-btn').textContent;
                    const loadingBoxText = document.getElementById('diag-health-report').textContent;
                    await new Promise(r => setTimeout(r, 80));
                    document.getElementById('view-logs').click();
                    for (let i = 0; i < 60 && busy; i++) await new Promise(r => setTimeout(r, 25));
                    // Wait beyond the delayed TLS response to confirm stale health check does NOT overwrite logs
                    await new Promise(r => setTimeout(r, 750));
                    return {
                        loadingBtnText,
                        loadingBoxText,
                        reportHidden: document.getElementById('diag-health-report').hidden,
                        reportChildren: document.getElementById('diag-health-report').children.length,
                        logToolbarHidden: document.getElementById('diag-log-toolbar').hidden,
                        btnTextAfter: document.getElementById('diag-health-check-btn').textContent,
                        btnDisabledAfter: document.getElementById('diag-health-check-btn').disabled,
                    };
                })()""")
                assert race_res["loadingBtnText"] == "正在执行全面体检…", race_res
                assert race_res["loadingBoxText"] == "正在执行全面体检…", race_res
                assert race_res["reportHidden"] is True and race_res["reportChildren"] == 0, race_res
                assert race_res["logToolbarHidden"] is False, race_res
                assert race_res["btnTextAfter"] == "一键全面体检" and race_res["btnDisabledAfter"] is False, race_res

                # Switching to logs hides health report; switching host clears & hides health report
                cdp.eval("document.getElementById('diag-health-check-btn').click();")
                wait_until(cdp, "!document.getElementById('diag-health-check-btn').disabled && !document.getElementById('diag-health-report').hidden && document.getElementById('diag-log-toolbar').hidden", "health check re-shown")
                cdp.eval("document.getElementById('check-tls').click();")
                wait_until(cdp, "!busy && document.getElementById('diag-health-report').hidden && !document.getElementById('diag-output').hidden", "check-tls cancels/hides health report")
                cdp.eval("document.getElementById('diag-health-check-btn').click();")
                wait_until(cdp, "!document.getElementById('diag-health-check-btn').disabled && !document.getElementById('diag-health-report').hidden", "health check re-shown before host switch")
                cdp.eval("changeHost('site_b', false);")
                wait_until(cdp, "!busy && selected === 'site_b' && document.getElementById('diag-health-report').hidden && document.getElementById('diag-health-report').children.length === 0", "host switch cleared health report")
                cdp.eval("changeHost('site_a', false);")
                wait_until(cdp, "!busy && selected === 'site_a'", "restored site_a after health check")
                # Leave health report visible during 6-viewport x light/dark geometry audit below
                cdp.eval("document.getElementById('diag-health-check-btn').click();")
                wait_until(cdp, "!document.getElementById('diag-health-check-btn').disabled && !document.getElementById('diag-health-report').hidden", "health report visible for geometry audit")
                print("STAGE1_UX_PACK_UI_OK")

                geom_viewports = ((1440, 900), (1280, 800), (1024, 768), (768, 1024), (390, 844), (320, 568))
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width, height in geom_viewports:
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 640})
                        for v in ("overview", "users", "hosts", "migration"):
                            cdp.eval(f"view('{v}');")
                            if v == "hosts":
                                cdp.eval("showHostPane('inventory');")
                            if v == "overview":
                                # Exercise dual-stack #speed-stack select alignment & dropdown arrow in .speed-actions
                                cdp.eval("document.getElementById('speed-stack').hidden = false;")
                            check_layout_geometry(cdp, f"console-{v}-{theme}", page_kind="console", width=width)
                            if v == "overview":
                                cdp.eval("document.getElementById('speed-stack').hidden = true;")
                            if v == "overview" and width in (1280, 768, 390, 320):
                                # Also verify non-empty auto-refresh status banner does not break toolbar/title alignment
                                cdp.eval("document.getElementById('overview-auto-status').textContent = '自动刷新暂不可用（连接或网络异常），稍后将自动重试。';")
                                check_layout_geometry(cdp, f"console-overview-autostatus-{theme}", page_kind="console", width=width)
                                cdp.eval("document.getElementById('overview-auto-status').textContent = '';")
                            if v == "migration" and width in (1280, 1024, 768, 390, 320):
                                # Audit expanded #disaster-restore-panel & members preview geometry
                                cdp.eval("""(() => {
                                    document.getElementById('disaster-preview').textContent = '验真通过 · 文件数 12 · 备份时间 2026-12-25T00:00:00Z';
                                    document.getElementById('disaster-preview').hidden = false;
                                    document.getElementById('disaster-restore-scope').textContent = '目标：site-a · 恢复范围：12 个已验真文件。';
                                    document.getElementById('disaster-restore-members').textContent = 'etc/vps-control/state.json\\netc/nginx/sites-enabled/site.conf';
                                    document.getElementById('disaster-restore-panel').hidden = false;
                                    document.querySelector('.disaster-members-details').open = true;
                                })()""")
                                check_layout_geometry(cdp, f"console-migration-restore-open-{theme}", page_kind="console", width=width)
                                cdp.eval("""(() => {
                                    document.querySelector('.disaster-members-details').open = false;
                                    document.getElementById('disaster-restore-panel').hidden = true;
                                    document.getElementById('disaster-preview').hidden = true;
                                    document.getElementById('disaster-preview').textContent = '';
                                })()""")
                            if v == "hosts" and width in (1280, 390, 320):
                                cdp.eval("showHostPane('enroll');")
                                for estep in ("prepare", "connect", "followup"):
                                    cdp.eval(f"document.querySelector('[data-wizard-jump=\"{estep}\"]').click();")
                                    check_layout_geometry(cdp, f"console-hosts-{estep}-{theme}", page_kind="console", width=width)
                                cdp.eval("showHostPane('inventory');")
                        cdp.eval("view('settings');")
                        for stab in ("node", "portal", "routing", "billing"):
                            cdp.eval(f"setSettingsTab('{stab}');")
                            check_layout_geometry(cdp, f"console-settings-{stab}-{theme}", page_kind="console", width=width)
                if hosted_orig_host_name:
                    cdp.eval(f"""(() => {{
                        const h = websiteServerHost();
                        if (h) {{ h.name = {json.dumps(hosted_orig_host_name)}; renderHosts(); }}
                    }})()""")
                cdp.eval("delete document.documentElement.dataset.theme;")

                # 4) Verify public homepage '/' reflects saved home_ui (XSS safe + quick links + WCAG AA contrast)
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                cdp.call("Page.navigate", {"url": f"{base}/"})
                wait_until(cdp, "document.querySelector('.brand-mark')?.textContent === 'VeilportLab'", "public homepage custom brand")
                home_state = cdp.eval("""(() => {
                    const visiblePanelLinks = [...document.querySelectorAll('a[href="/panel/"]')].filter((el) => {
                        if (el.hidden || el.closest('[hidden]')) return false;
                        const style = getComputedStyle(el);
                        const rect = el.getBoundingClientRect();
                        return style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0;
                    });
                    const docsCard = [...document.querySelectorAll('#home-quick-links-grid .quick-link-card')]
                        .find((el) => el.textContent.includes('项目文档'));
                    return {
                        brand: document.querySelector('.brand-mark').textContent,
                        heroTitle: document.getElementById('hero-title').textContent,
                        heroSubtitle: document.querySelector('.hero-subtitle').textContent,
                        bio: document.querySelector('.hero-bio').textContent,
                        footerNote: document.getElementById('home-footer-note').textContent,
                        quickLinksVisible: !document.getElementById('home-quick-links').hidden,
                        quickLinksCount: document.querySelectorAll('#home-quick-links-grid .quick-link-card').length,
                        injectedImgs: document.querySelector('.hero-subtitle').querySelectorAll('img').length,
                        visiblePanelLinkCount: visiblePanelLinks.length,
                        docsHref: docsCard ? docsCard.getAttribute('href') : '',
                        docsTarget: docsCard ? docsCard.getAttribute('target') : '',
                        docsRel: docsCard ? docsCard.getAttribute('rel') : '',
                    };
                })()""")
                assert home_state["brand"] == "VeilportLab", home_state
                assert home_state["heroTitle"] == "Veilport Studio", home_state
                assert home_state["heroSubtitle"] == "<img src=x onerror=alert(1)>安全副标题", home_state
                assert home_state["injectedImgs"] == 0, home_state
                assert home_state["quickLinksVisible"] is True and home_state["quickLinksCount"] == 3, home_state
                assert home_state["visiblePanelLinkCount"] == 0, home_state
                assert home_state["docsHref"] == "https://docs.example.com/guide", home_state
                assert home_state["docsTarget"] == "_blank" and home_state["docsRel"] == "noopener noreferrer", home_state
                check_theme_contrast(cdp, [
                    [".quick-link-card .quick-link-head span:first-child", 4.5],
                    [".quick-link-card .quick-link-note", 4.5],
                ], "p2-public-home-ui")
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width, height in ((1440, 900), (1280, 800), (1024, 768), (768, 1024), (390, 844), (320, 568)):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 640})
                        check_layout_geometry(cdp, f"home-{theme}", page_kind="home", width=width)
                    for width in (320, 390, 1440):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 640})
                        check_layout(cdp, f"p2-home-{theme}")
                cdp.eval("delete document.documentElement.dataset.theme;")

                # 5) Verify /sub/<token> reflects saved subscription_ui (XSS safe + token-authed rules_url + 320px/390px)
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                sub_portal_node = dict(site_a_node, name=site_a_node.get("name") or "主节点", users=[site_a_node["users"][0]])
                with patch.object(hosted, "subscription_node", return_value=sub_portal_node):
                    cdp.call("Page.navigate", {"url": f"{base}/sub/{'B' * 43}"})
                    wait_until(cdp, "document.getElementById('sub-brand-name') && document.getElementById('sub-brand-name').textContent === 'P1Brand'", "sub portal custom brand")
                # P2-2: Verify enforced_suspended banner and status pill in /sub/<token>
                sub_susp_node = copy.deepcopy(sub_portal_node)
                sub_susp_node["users"][0]["enforced_suspended"] = True
                sub_susp_node["users"][0]["enforced_reason"] = "quota"
                with patch.object(hosted, "subscription_node", return_value=sub_susp_node):
                    cdp.call("Page.navigate", {"url": f"{base}/sub/{'D' * 43}"})
                    wait_until(cdp, "document.getElementById('sub-enforced-banner') && !document.getElementById('sub-enforced-banner').hidden", "sub enforced banner visible")
                assert cdp.eval("document.getElementById('sub-status-pill').textContent") == "已超额暂停"
                assert "流量配额上限" in cdp.eval("document.getElementById('sub-enforced-banner').textContent")
                check_theme_contrast(cdp, [
                    ["#sub-enforced-banner", 4.5],
                    ["#sub-status-pill", 4.5],
                ], "phase1-sub-enforced")
                with patch.object(hosted, "subscription_node", return_value=sub_portal_node):
                    cdp.call("Page.navigate", {"url": f"{base}/sub/{'B' * 43}"})
                    wait_until(cdp, "document.getElementById('sub-brand-name') && document.getElementById('sub-brand-name').textContent === 'P1Brand' && document.getElementById('sub-enforced-banner').hidden", "sub portal normal restored")
                sub_state = cdp.eval("""({
                    brand: document.getElementById('sub-brand-name').textContent,
                    customNote: document.getElementById('sub-custom-note').textContent,
                    supportNote: document.getElementById('sub-support-note').textContent,
                    clashHidden: document.getElementById('btn-clash').hidden,
                    qrHidden: document.getElementById('sub-qr-wrap').hidden,
                    injectedImgs: document.getElementById('sub-custom-note').querySelectorAll('img').length,
                    rulesHref: document.getElementById('btn-rocket-rules').href,
                })""")
                assert sub_state["brand"] == "P1Brand", sub_state
                assert sub_state["customNote"] == "<img src=x onerror=alert(1)>自定义提示", sub_state
                assert sub_state["supportNote"] == "客服微信", sub_state
                assert sub_state["clashHidden"] is True and sub_state["qrHidden"] is True, sub_state
                assert sub_state["injectedImgs"] == 0, sub_state
                assert "?format=sr-rules" in sub_state["rulesHref"], sub_state
                check_theme_contrast(cdp, [
                    ["#sub-custom-note", 4.5],
                    ["#sub-support-note", 4.5],
                ], "p1-sub-portal")
                check_theme_focus_ring(cdp, "sub")
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width, height in ((1440, 900), (1280, 800), (1024, 768), (768, 1024), (390, 844), (320, 568)):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 640})
                        check_layout_geometry(cdp, f"sub-{theme}", page_kind="sub", width=width)
                    for width in (320, 390):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": True})
                        check_layout(cdp, f"p1-sub-{theme}")

                # Also audit /panel/login across 6 viewports x light/dark (clear session cookie first so /panel/login does not redirect)
                cdp.call("Network.enable")
                cdp.call("Network.clearBrowserCookies")
                cdp.call("Page.navigate", {"url": f"{base}/panel/login"})
                wait_until(cdp, "Boolean(document.getElementById('login-form'))", "login geometry loaded")
                check_theme_focus_ring(cdp, "login")
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width, height in ((1440, 900), (1280, 800), (1024, 768), (768, 1024), (390, 844), (320, 568)):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 640})
                        check_layout_geometry(cdp, f"login-{theme}", page_kind="login", width=width)
                cdp.eval("delete document.documentElement.dataset.theme;")
                print("LAYOUT_GEOMETRY_OK")

                # 6) Verify /sub/<token> with ALL client toggles OFF hides empty #sub-alternatives & #sub-rocket-guide
                prefs_all_off = app.panel_prefs.load_prefs(app.DATA)
                prefs_all_off["subscription_ui"].update({
                    "show_shadowrocket": False,
                    "show_clash": False,
                    "show_singbox": False,
                    "show_raw_uri": False,
                    "show_qrcode": False,
                })
                app.panel_prefs.save_prefs(app.DATA, prefs_all_off)
                with patch.object(hosted, "subscription_node", return_value=sub_portal_node):
                    cdp.call("Page.navigate", {"url": f"{base}/sub/{'C' * 43}"})
                    wait_until(
                        cdp,
                        "location.pathname.endsWith('CCCCCCCC') && document.getElementById('sub-user-title') && document.getElementById('sub-user-title').textContent !== '正在加载…'",
                        "sub portal all-off rendered",
                    )
                all_off_state = cdp.eval("""({
                    altHidden: document.getElementById('sub-alternatives').hidden,
                    rocketGuideHidden: document.getElementById('sub-rocket-guide').hidden,
                    stepRules: document.getElementById('sub-step-rules-body').textContent,
                })""")
                assert all_off_state["altHidden"] is True, all_off_state
                assert all_off_state["rocketGuideHidden"] is True, all_off_state
                assert "Shadowrocket" not in all_off_state["stepRules"], all_off_state
                print("P1_P2_FEATURES_UI_OK")
            finally:
                server.shutdown()


def run_passkey_webauthn_e2e(cdp):
    """End-to-end Passkey / WebAuthn verification using Chrome CDP CTAP2 Virtual Authenticator on localhost."""
    import stat

    with tempfile.TemporaryDirectory() as td:
        data_dir = Path(td)
        _, _, site_a_node, site_a_summary, site_b_node, site_b_summary = build_mock_hosts_and_nodes()
        hosts = [
            {"id": "site_a", "name": "美国西雅图 5000 Mbps", "host": "192.0.2.18", "port": 2222, "user": "root", "local": True},
        ]

        def fake_probe(node):
            return {"exit_ip": "192.0.2.18", "elapsed_ms": 22}

        def fake_ssh(host, req):
            action = req.get("action")
            hid = host.get("id")
            if action in ("status", "status_readonly"):
                node = copy.deepcopy(site_a_node if hid == "site_a" else site_b_node)
                summary = copy.deepcopy(site_a_summary if hid == "site_a" else site_b_summary)
                for u in node["users"]:
                    u["has_subscription"] = bool(u.pop("subscription_token", None))
                node.pop("private_key", None)
                return {"installed": True, "active": True, "node": node, "usage": summary}
            if action == "logs":
                return {"logs": "ok", "total_lines": 1, "matched_lines": 1, "lines": 50, "level": "all", "keyword": ""}
            return {}

        class LocalhostPasskeyHandler(hosted.HostedHandler):
            def trusted(self):
                return self.client_address[0] in ("127.0.0.1", "::1")

            def valid_origin(self, origin):
                return origin is None or origin.startswith("http://localhost:")

            def send(self, status, body, content_type="application/json", extra_headers=None):
                if getattr(self, "set_cookie", None):
                    self.set_cookie = self.set_cookie.replace("; Secure", "")
                return super().send(status, body, content_type, extra_headers=extra_headers)

        with patch.object(app, "DATA", data_dir), \
                patch.object(hosted, "AUTH", data_dir / "admin.json"), \
                patch.object(hosted, "SESSIONS", {}), \
                patch.object(hosted, "ATTEMPTS", {}), \
                patch.object(hosted, "TOTP_ATTEMPTS", {}), \
                patch.object(hosted, "SENSITIVE_OP_ATTEMPTS", {}), \
                patch.object(hosted, "PASSKEY_LOGIN_CHALLENGES", hosted.OrderedDict()), \
                patch.object(hosted, "PASSKEY_REGISTER_CHALLENGES", hosted.OrderedDict()), \
                patch.object(hosted, "PASSKEY_LOGIN_ATTEMPTS", {}), \
                patch.object(hosted, "PASSKEY_OPTIONS_ATTEMPTS", {}), \
                patch.object(hosted, "COOKIE", "vps_passkey_session"), \
                patch.dict(os.environ, {"VPS_CONTROL_ORIGIN": "https://example.com"}), \
                patch.object(app, "probe", side_effect=fake_probe), \
                patch.object(app, "ssh_run", side_effect=fake_ssh):
            hosted.reset_sessions_cache()
            app.save_hosts({"hosts": hosts})
            app.remote.atomic(data_dir / "admin.json", hosted.password_record("InitPass1234"))
            server = app.ThreadingHTTPServer(("127.0.0.1", 0), LocalhostPasskeyHandler)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            authenticator_id = None
            try:
                base = f"http://localhost:{port}"
                cdp.call("Network.enable")
                cdp.call("Network.clearBrowserCookies")
                cdp.call("WebAuthn.enable")
                auth_res = cdp.call("WebAuthn.addVirtualAuthenticator", {
                    "options": {
                        "protocol": "ctap2",
                        "transport": "internal",
                        "hasResidentKey": True,
                        "hasUserVerification": True,
                        "isUserVerified": True,
                        "automaticPresenceSimulation": True,
                    }
                })
                authenticator_id = auth_res["authenticatorId"]

                # 1) Visit login page: passkey button must stay hidden before any passkey is registered
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False})
                cdp.call("Page.navigate", {"url": f"{base}/panel/login"})
                wait_until(cdp, "Boolean(document.getElementById('login-form')?.onsubmit)", "passkey login page loaded")
                time.sleep(0.25)
                assert cdp.eval("document.getElementById('passkey-login-section').hidden") is True, "passkey button must be hidden when none registered"

                # Login via admin password to reach settings
                cdp.eval("""(() => {
                    const f = document.getElementById('login-form');
                    f.elements.username.value = 'admin';
                    f.elements.password.value = 'InitPass1234';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "location.pathname === '/panel/' && document.getElementById('passkeys-security-card')", "panel loaded for passkey")

                # 2) Open Settings -> Billing & Security, register real CTAP2 passkey via navigator.credentials.create
                cdp.eval("view('settings'); setSettingsTab('billing');")
                wait_until(cdp, "document.getElementById('passkeys-count-pill')?.textContent === '未添加'", "passkeys card ready")
                assert cdp.eval("document.getElementById('passkeys-env-hint').hidden") is True
                cdp.eval("""(() => {
                    const f = document.getElementById('passkey-add-form');
                    f.elements.name.value = 'MacBook Touch ID';
                    f.elements.current_password.value = 'InitPass1234';
                    f.requestSubmit();
                })()""")
                wait_until(
                    cdp,
                    "document.getElementById('passkeys-count-pill')?.textContent === '已添加 1 个' && document.getElementById('passkeys-list').textContent.includes('MacBook Touch ID')",
                    "CTAP2 passkey registered",
                    timeout=12.0,
                )
                pk_file = data_dir / "passkeys.json"
                assert pk_file.is_file() and stat.S_IMODE(pk_file.stat().st_mode) == 0o600, "passkeys.json must exist with 0600"
                assert cdp.eval("document.getElementById('passkeys-list').textContent.includes('ES256') && document.getElementById('passkeys-list').textContent.includes('localhost')")

                # Verify WCAG AA contrast & 6-viewport geometry on Passkey settings card (light + dark)
                check_theme_contrast(cdp, [
                    ["#passkeys-count-pill", 4.5],
                    [".passkey-alg-pill", 4.5],
                    ["#passkey-add-btn", 4.5],
                ], "passkey-settings")
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width, height in ((1440, 900), (1280, 800), (1024, 768), (768, 1024), (390, 844), (320, 568)):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 640})
                        check_layout_geometry(cdp, f"passkey-settings-{theme}", page_kind="console", width=width)
                cdp.eval("delete document.documentElement.dataset.theme;")

                # 3) Logout, navigate to /panel/login -> passkey login button appears automatically
                cdp.eval("document.getElementById('logout')?.click() || fetch('/panel/api/logout', {method:'POST', headers:{'X-CSRF-Token': token}})")
                wait_until(cdp, "location.pathname === '/panel/login'", "redirected to login after logout")
                wait_until(
                    cdp,
                    "document.getElementById('passkey-login-section') && !document.getElementById('passkey-login-section').hidden",
                    "passkey login button visible",
                )
                assert "Touch ID / Face ID" in cdp.eval("document.getElementById('passkey-login-btn').textContent")

                # Verify WCAG AA contrast & 6-viewport geometry on login page WITH Passkey button visible
                check_theme_contrast(cdp, [
                    ["#passkey-login-btn", 4.5],
                    [".passkey-divider", 4.5],
                ], "passkey-login")
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width, height in ((1440, 900), (1280, 800), (1024, 768), (768, 1024), (390, 844), (320, 568)):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 640})
                        check_layout_geometry(cdp, f"passkey-login-{theme}", page_kind="login", width=width)
                cdp.eval("delete document.documentElement.dataset.theme;")
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False})

                # 4) Check remember-me + click Passkey login button -> real CTAP2 navigator.credentials.get -> /panel/
                cdp.eval("""(() => {
                    document.getElementById('remember').checked = true;
                    document.getElementById('passkey-login-btn').click();
                })()""")
                wait_until(cdp, "location.pathname === '/panel/' && document.getElementById('passkeys-security-card')", "CTAP2 passkey login succeeded", timeout=12.0)

                # Remembered session persisted to sessions.json
                sessions_file = data_dir / "sessions.json"
                assert sessions_file.is_file(), "passkey login with remember=true must persist sessions.json"
                sess_doc = json.loads(sessions_file.read_text(encoding="utf-8"))
                assert len(sess_doc.get("sessions") or []) >= 1 and sess_doc["sessions"][0]["remembered"] is True

                # 5) Inspect updated last_used_at, test in-place rename (validation, mutual exclusion, Escape, WCAG/6-viewport, persistence), then delete
                cdp.eval("view('settings'); setSettingsTab('billing');")
                wait_until(
                    cdp,
                    "document.getElementById('passkeys-list').textContent.includes('MacBook Touch ID') && !document.getElementById('passkeys-list').textContent.includes('尚未使用')",
                    "passkey last_used_at updated",
                )
                cdp.eval("document.querySelector('[data-passkey-rename-trigger]').click()")
                wait_until(
                    cdp,
                    "document.querySelector('.passkey-rename-inline input[name=\"name\"]')?.value === 'MacBook Touch ID'",
                    "inline rename form opened with prefilled name",
                )
                # Verify WCAG AA contrast & 6-viewport geometry WITH inline rename form open (including >=16px mobile input)
                check_theme_contrast(cdp, [
                    [".passkey-rename-label", 4.5],
                    [".passkey-rename-inline button[type=\"submit\"]", 4.5],
                ], "passkey-rename-inline")
                for theme in ("light", "dark"):
                    cdp.eval(f"document.documentElement.dataset.theme = '{theme}';")
                    for width, height in ((1440, 900), (1280, 800), (1024, 768), (768, 1024), (390, 844), (320, 568)):
                        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 640})
                        check_layout_geometry(cdp, f"passkey-rename-{theme}", page_kind="console", width=width)
                        if width < 640:
                            fs = cdp.eval("parseFloat(getComputedStyle(document.querySelector('.passkey-rename-label input')).fontSize)")
                            assert fs >= 16.0, f"mobile rename input font-size must be >= 16px, got {fs}"
                cdp.eval("delete document.documentElement.dataset.theme;")
                cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False})

                # Whitespace-only input shows inline error without closing
                cdp.eval("""(() => {
                    const f = document.querySelector('.passkey-rename-inline');
                    f.elements.name.value = '   ';
                    f.requestSubmit();
                })()""")
                wait_until(
                    cdp,
                    "document.querySelector('.passkey-rename-inline .passkey-inline-error') && !document.querySelector('.passkey-rename-inline .passkey-inline-error').hidden",
                    "inline rename empty validation shown",
                )

                # Mutual exclusion: opening delete closes rename; opening rename closes delete; Escape closes rename
                cdp.eval("document.querySelector('[data-passkey-delete-trigger]').click()")
                wait_until(cdp, "Boolean(document.querySelector('.passkey-delete-inline')) && !document.querySelector('.passkey-rename-inline')", "delete closed rename")
                cdp.eval("document.querySelector('[data-passkey-rename-trigger]').click()")
                wait_until(cdp, "Boolean(document.querySelector('.passkey-rename-inline')) && !document.querySelector('.passkey-delete-inline')", "rename closed delete")
                cdp.eval("document.querySelector('.passkey-rename-inline').dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true, cancelable: true}))")
                wait_until(cdp, "!document.querySelector('.passkey-rename-inline')", "Escape closed rename form")

                # Perform real in-place rename and verify UI + disk persistence
                cdp.eval("document.querySelector('[data-passkey-rename-trigger]').click()")
                wait_until(cdp, "Boolean(document.querySelector('.passkey-rename-inline input[name=\"name\"]'))", "inline rename reopened")
                cdp.eval("""(() => {
                    const f = document.querySelector('.passkey-rename-inline');
                    f.elements.name.value = '书房 MacBook Pro Touch ID';
                    f.requestSubmit();
                })()""")
                wait_until(
                    cdp,
                    "!document.querySelector('.passkey-rename-inline') && document.querySelector('#passkeys-list .security-row-title strong')?.textContent === '书房 MacBook Pro Touch ID'",
                    "passkey renamed in place",
                )
                assert stat.S_IMODE(pk_file.stat().st_mode) == 0o600, "passkeys.json must stay 0600 after rename"
                pk_doc_renamed = json.loads(pk_file.read_text(encoding="utf-8"))
                assert pk_doc_renamed["credentials"][0]["name"] == "书房 MacBook Pro Touch ID"

                # Delete renamed passkey using in-page password confirmation (no window.prompt)
                cdp.eval("document.querySelector('[data-passkey-delete-trigger]').click()")
                wait_until(cdp, "Boolean(document.querySelector('.passkey-delete-inline input[name=\"current_password\"]'))", "inline delete confirm opened")

                # Wrong password shows inline error without deleting
                cdp.eval("""(() => {
                    const f = document.querySelector('.passkey-delete-inline');
                    f.elements.current_password.value = 'WrongPass999';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "document.querySelector('.passkey-inline-error') && !document.querySelector('.passkey-inline-error').hidden", "inline delete error shown")

                # Correct password deletes passkey cleanly
                cdp.eval("""(() => {
                    const f = document.querySelector('.passkey-delete-inline');
                    f.elements.current_password.value = 'InitPass1234';
                    f.requestSubmit();
                })()""")
                wait_until(cdp, "document.getElementById('passkeys-count-pill')?.textContent === '未添加'", "passkey deleted via inline confirm")

                # Verify audit events were recorded
                ev_names = [e["event"] for e in app.audit_log.query_events(data_dir, limit=30, event_prefix="passkey")]
                assert {"passkey_register", "passkey_login_success", "passkey_rename", "passkey_delete"}.issubset(set(ev_names)), ev_names
                print("PASSKEY_WEBAUTHN_E2E_OK")
            finally:
                if authenticator_id:
                    try:
                        cdp.call("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": authenticator_id})
                    except Exception:
                        pass
                try:
                    cdp.call("WebAuthn.disable")
                except Exception:
                    pass
                server.shutdown()
                server.server_close()
                t.join(timeout=5)


def main():
    with tempfile.TemporaryDirectory() as profile:
        proc, cdp = start_chrome(profile)
        try:
            downloads = Path(profile) / "downloads"
            downloads.mkdir(mode=0o700)
            cdp.call("Browser.setDownloadBehavior", {"behavior": "allow", "downloadPath": str(downloads)})
            run_hosted_verification(cdp)
            run_multi_host_usage_math(cdp, downloads)
            run_local_verification(cdp)
            run_passkey_webauthn_e2e(cdp)
            # No legacy plaintext JSON backup downloads should be produced.
            assert list(downloads.glob("*.json")) == [], "Unexpected legacy JSON download"
            assert not cdp.exceptions, f"JS runtime exceptions found: {cdp.exceptions}"
            print("ZERO_JS_EXCEPTIONS_OK")
        finally:
            cdp.close()
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    main()
