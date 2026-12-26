"""Automated architecture guardrails enforced on every test run.

Checks:
1. Zero third-party Python dependencies across all production scripts/modules.
2. Module layering, no top-level circular imports, and hosted/local isolation.
3. remote.py single-file standalone execution constraint (stdlib-only, runnable via stdin).
4. Single source of truth for runtime packaging & static web assets (app.py, hosted.py, release_manifest.py).
5. Frontend zero-CDN, no transition:all, cursor semantics, DOM ID & heading contracts.
6. .gitignore allowlist integrity and repository cleanliness (no tracked secrets or output/ junk).
7. Zero broken relative Markdown links in core documentation.
"""
import ast
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CONTROL_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = CONTROL_DIR.parents[1]
WEB_DIR = CONTROL_DIR / "web"

if str(CONTROL_DIR) not in sys.path:
    sys.path.insert(0, str(CONTROL_DIR))

import app
import hosted
import release_manifest


def _production_py_files() -> list[Path]:
    dirs = [
        PROJECT_ROOT / "outputs" / "vps-control",
        PROJECT_ROOT / "outputs" / "vps-backup",
        PROJECT_ROOT / "outputs" / "vps-infra",
        PROJECT_ROOT / "outputs" / "vps-monitor",
        PROJECT_ROOT / "work",
    ]
    files: list[Path] = []
    for d in dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.py")):
            if p.name.startswith("test_") or p.name == "verify_loopback_browser.py":
                continue
            files.append(p)
    return files


def _all_internal_module_names() -> set[str]:
    names = set()
    for p in _production_py_files():
        names.add(p.stem)
    return names


def _extract_imports(path: Path, *, top_level_only: bool = False) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    nodes = tree.body if top_level_only else list(ast.walk(tree))
    imported: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                imported.add(node.module.split(".")[0])
    return imported


class TestArchitectureGuardrails(unittest.TestCase):
    def test_zero_third_party_python_dependencies(self):
        stdlib = set(sys.stdlib_module_names)
        internal = _all_internal_module_names()
        allowed = stdlib | internal | {"__future__"}
        violations = []
        for path in _production_py_files():
            used = _extract_imports(path, top_level_only=False)
            extra = sorted(used - allowed)
            if extra:
                violations.append(f"{path.relative_to(PROJECT_ROOT)}: {extra}")
        self.assertEqual(violations, [], f"检测到非标准库第三方依赖: {violations}")

    def test_remote_py_is_standalone_stdlib_only_and_stdin_runnable(self):
        remote_path = CONTROL_DIR / "remote.py"
        stdlib = set(sys.stdlib_module_names) | {"__future__"}
        used = _extract_imports(remote_path, top_level_only=False)
        non_stdlib = sorted(used - stdlib)
        self.assertEqual(
            non_stdlib,
            [],
            f"remote.py 必须保持单文件零内部依赖，发现禁止导入: {non_stdlib}",
        )
        # Verify remote.py parses and runs an invalid-action check via stdin in an isolated empty cwd
        code = remote_path.read_text(encoding="utf-8")
        probe_script = (
            "import sys, types\n"
            "m = types.ModuleType('remote_stdin')\n"
            "exec(sys.stdin.read(), m.__dict__)\n"
            "assert callable(m.run) and callable(m.validate) and callable(m.atomic)\n"
            "print('REMOTE_STDIN_OK')\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, "-I", "-c", probe_script],
                input=code,
                text=True,
                capture_output=True,
                cwd=tmp,
                timeout=15,
            )
        self.assertEqual(proc.returncode, 0, f"remote.py 隔离 stdin 加载失败: {proc.stderr}")
        self.assertIn("REMOTE_STDIN_OK", proc.stdout)

    def test_module_layering_and_no_top_level_cycles(self):
        control_mods = {
            p.stem: p
            for p in sorted(CONTROL_DIR.glob("*.py"))
            if not p.name.startswith(("test_", "verify_"))
        }
        # 1) Layer 0 modules must never import higher layers
        for base_mod in ("release_manifest", "remote", "dnspod", "askpass", "runtime_env"):
            if base_mod not in control_mods:
                continue
            used = _extract_imports(control_mods[base_mod], top_level_only=False) & set(control_mods)
            self.assertEqual(
                used,
                set(),
                f"基础层模块 {base_mod}.py 不得依赖同仓上层模块: {sorted(used)}",
            )

        # 1b) Layer 1 pure storage/config modules may only import Layer 0 (runtime_env)
        for layer1_mod in ("panel_prefs", "measurements_store", "home_ui", "alert_config", "totp_auth", "webauthn_auth", "audit_log", "session_store"):
            self.assertIn(layer1_mod, control_mods, f"缺少 Layer 1 模块: {layer1_mod}.py")
            used = _extract_imports(control_mods[layer1_mod], top_level_only=False) & set(control_mods)
            extra_l1 = used - {"runtime_env"}
            self.assertEqual(
                extra_l1,
                set(),
                f"Layer 1 模块 {layer1_mod}.py 仅允许依赖 stdlib 与 runtime_env，发现禁止导入: {sorted(extra_l1)}",
            )

        # 2) hosted.py must never import local-only modules directly
        hosted_imports = _extract_imports(control_mods["hosted"], top_level_only=False)
        forbidden_in_hosted = hosted_imports & {"dnspod", "enroll", "terminal_session"}
        self.assertEqual(
            forbidden_in_hosted,
            set(),
            f"公网模块 hosted.py 禁止直接依赖仅本机模块: {sorted(forbidden_in_hosted)}",
        )

        # 3) No top-level circular imports among outputs/vps-control production modules
        graph = {
            name: sorted(_extract_imports(path, top_level_only=True) & set(control_mods))
            for name, path in control_mods.items()
        }
        visiting: set[str] = set()
        visited: set[str] = set()
        cycles: list[list[str]] = []

        def dfs(node: str, trail: list[str]):
            visiting.add(node)
            for nxt in graph.get(node, []):
                if nxt in visiting:
                    cycles.append(trail[trail.index(nxt):] + [nxt])
                elif nxt not in visited:
                    dfs(nxt, trail + [nxt])
            visiting.remove(node)
            visited.add(node)

        for mod in sorted(graph):
            if mod not in visited:
                dfs(mod, [mod])
        self.assertEqual(cycles, [], f"检测到顶层循环导入: {cycles}")

    def test_hosted_local_permission_boundary_invariants(self):
        self.assertTrue(app.Handler.local_enrollment)
        self.assertFalse(hosted.HostedHandler.local_enrollment)
        app_src = (CONTROL_DIR / "app.py").read_text(encoding="utf-8")
        self.assertIn('self.path == "/api/dnspod"', app_src)
        self.assertIn('self.path.startswith("/api/terminal/")', app_src)
        self.assertIn("if not self.local_enrollment:", app_src)

    def test_web_assets_consistent_across_index_app_hosted_and_manifest(self):
        index_html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        css_refs = re.findall(r'<link[^>]+rel="stylesheet"[^>]+href="(/[^"]+)"', index_html)
        js_refs = re.findall(r'<script[^>]+src="(/[^"]+)"', index_html)
        self.assertGreaterEqual(len(css_refs), 1, "index.html 缺少样式表引用")
        self.assertGreaterEqual(len(js_refs), 2, "index.html 缺少前端脚本引用")
        # home-theme.js must load synchronously first before CSS (zero-FOUC), qrcode.js first among deferred UI scripts, ui.js last
        self.assertEqual(js_refs[0], "/home-theme.js", "home-theme.js 必须是第一个同步加载脚本")
        self.assertEqual(js_refs[1], "/qrcode.js", "qrcode.js 必须是 UI 依赖中的第一个脚本")
        self.assertEqual(js_refs[-1], "/ui.js", "ui.js 必须是最后一个入口脚本")

        # Verify all 4 pages load home-theme.js synchronously before any stylesheet and declare color-scheme
        for page_name in ("home.html", "index.html", "login.html", "sub.html"):
            html = (WEB_DIR / page_name).read_text(encoding="utf-8")
            self.assertIn('<meta name="color-scheme" content="light dark">', html, f"{page_name} 缺少 color-scheme 元标签")
            theme_m = re.search(r'<script([^>]*)src="[^"]*home-theme\.js"([^>]*)>', html)
            css_m = re.search(r'<link[^>]+rel="stylesheet"', html)
            self.assertIsNotNone(theme_m, f"{page_name} 缺少 home-theme.js")
            self.assertIsNotNone(css_m, f"{page_name} 缺少样式表")
            attrs = (theme_m.group(1) + " " + theme_m.group(2)).lower()
            self.assertNotIn("defer", attrs, f"{page_name} 的 home-theme.js 禁止 defer")
            self.assertNotIn("async", attrs, f"{page_name} 的 home-theme.js 禁止 async")
            self.assertLess(theme_m.start(), css_m.start(), f"{page_name} 的 home-theme.js 必须在样式表之前执行")

        runtime_files = set(release_manifest.panel_runtime_files(CONTROL_DIR))
        self.assertNotIn("snapshot_prototype.py", runtime_files, "测试原型 snapshot_prototype.py 禁止进入生产发布清单")
        for req_mod in ("panel_prefs.py", "measurements_store.py", "home_ui.py", "alert_config.py", "totp_auth.py", "webauthn_auth.py", "audit_log.py", "session_store.py"):
            self.assertIn(req_mod, runtime_files, f"release_manifest 缺少核心运行时模块: {req_mod}")
        self.assertNotIn("/var/lib/vps-web/sessions.json", release_manifest.WEB_DATA_FILES, "sessions.json 严禁进入整站备份清单")
        import disaster_archive
        self.assertNotIn("/var/lib/vps-web/sessions.json", disaster_archive.REMOTE_FILES, "sessions.json 严禁进入 disaster_archive.REMOTE_FILES")
        self.assertNotIn("var/lib/vps-web/sessions.json", disaster_archive.OPTIONAL_WEB_DATA_MEMBERS, "sessions.json 严禁进入 OPTIONAL_WEB_DATA_MEMBERS")
        for req_data in (
            "/var/lib/vps-web/site.json",
            "/var/lib/vps-web/panel-prefs.json",
            "/var/lib/vps-web/home-ui.json",
            "/var/lib/vps-web/home.custom.html",
            "/var/lib/vps-web/alert-config.json",
            "/var/lib/vps-web/totp.json",
            "/var/lib/vps-web/passkeys.json",
            "/var/lib/vps-web/audit.log.jsonl",
        ):
            self.assertIn(req_data, release_manifest.WEB_DATA_FILES, f"release_manifest.WEB_DATA_FILES 缺少: {req_data}")
        hosted_page = hosted.render_panel_html() if hasattr(hosted, "render_panel_html") else None

        for asset_url in css_refs + js_refs:
            rel_name = asset_url.lstrip("/")
            disk_path = WEB_DIR / rel_name
            self.assertTrue(disk_path.is_file(), f"index.html 引用的资源不存在: {asset_url}")
            self.assertIn(f"web/{rel_name}", runtime_files, f"release_manifest 缺少前端资源: web/{rel_name}")
            if hosted_page is not None:
                expected_attr = f'href="/panel/{rel_name}"' if rel_name.endswith(".css") else f'src="/panel/{rel_name}"'
                self.assertIn(expected_attr, hosted_page, f"hosted /panel/ 未重写资源路径: {expected_attr}")
            else:
                hosted_src = (CONTROL_DIR / "hosted.py").read_text(encoding="utf-8")
                self.assertIn(f"/panel/{rel_name}", hosted_src, f"hosted.py 未重写资源路径: {asset_url}")

        # Verify every index.html asset is also served by app.Handler
        app_paths = app.local_static_paths() if hasattr(app, "local_static_paths") else None
        app_src = (CONTROL_DIR / "app.py").read_text(encoding="utf-8")
        for asset_url in css_refs + js_refs:
            if app_paths is not None:
                self.assertIn(asset_url, app_paths, f"app.Handler 未注册静态路由: {asset_url}")
            else:
                self.assertIn(f'"{asset_url}"', app_src, f"app.Handler 未注册静态路由: {asset_url}")

    def test_frontend_zero_cdn_and_design_contracts(self):
        forbidden_hosts = (
            "fonts.googleapis.com",
            "fonts.gstatic.com",
            "cdn.jsdelivr.net",
            "unpkg.com",
            "cdnjs.cloudflare.com",
            "esm.sh",
            "cdn.bootcdn.net",
            "ajax.googleapis.com",
        )
        for path in sorted(WEB_DIR.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in {".html", ".css", ".js"}:
                continue
            text = path.read_text(encoding="utf-8")
            for host in forbidden_hosts:
                self.assertNotIn(host, text, f"前端文件禁止外部 CDN/字体引用 ({host}): {path.name}")

        style_css = (WEB_DIR / "style.css").read_text(encoding="utf-8")
        hosted_css = (WEB_DIR / "hosted.css").read_text(encoding="utf-8")
        home_css = (WEB_DIR / "home.css").read_text(encoding="utf-8")
        for name, css in (("style.css", style_css), ("hosted.css", hosted_css), ("home.css", home_css)):
            self.assertIsNone(
                re.search(r"transition\s*:\s*all\b", css, flags=re.I),
                f"{name} 禁止使用 transition: all",
            )
        self.assertIn("not-allowed", style_css, "style.css 必须保留常温禁用态 cursor: not-allowed")
        self.assertIn("cursor: wait", style_css, "style.css 必须保留异步忙碌态 cursor: wait")

        # Key DOM ID contracts in index.html
        index_html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        for dom_id in (
            "host-form",
            "notice",
            "site-server-name",
            "website-migration",
            "wizard-back-prepare",
            "guide-start-command",
            "migration-local-command",
        ):
            self.assertIn(f'id="{dom_id}"', index_html, f"index.html 缺少关键 DOM ID: #{dom_id}")

        # No trailing Chinese period in main <h1> titles
        for html_name in ("home.html", "login.html", "index.html"):
            html = (WEB_DIR / html_name).read_text(encoding="utf-8")
            for h1 in re.findall(r"<h1[^>]*>(.*?)</h1>", html, flags=re.S):
                clean = re.sub(r"<[^>]+>", "", h1).strip()
                self.assertFalse(clean.endswith("。"), f"{html_name} 大标题不得以中文句号结尾: {clean}")

    def test_gitignore_allowlist_and_tracked_tree_hygiene(self):
        gi = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
        for required_rule in (
            "\n*\n",
            "\n!*/\n",
            "**/.local/",
            "*.enc",
            "*ed25519",
            "**/hosts.json",
            "**/admin.json",
            "**/site.json",
            "**/dnspod.json",
            "**/alert-config.json",
            "**/panel-prefs.json",
            "**/home-ui.json",
            "**/home.custom.html",
            "**/totp.json",
            "**/passkeys.json",
            "**/sessions.json",
            "**/audit.log.jsonl",
            "*passphrase*",
        ):
            self.assertIn(required_rule, "\n" + gi + "\n", f".gitignore 缺少关键防护规则: {required_rule.strip()}")

        tracked = subprocess.check_output(
            ["git", "ls-files"], cwd=str(PROJECT_ROOT), text=True
        ).splitlines()
        for rel in tracked:
            self.assertFalse(rel.startswith("output/"), f"禁止跟踪顶级临时目录 output/: {rel}")
            self.assertNotIn("/.local/", "/" + rel, f"严禁跟踪 .local/ 私密文件: {rel}")
            self.assertFalse(rel.endswith(".enc"), f"严禁跟踪加密备份文件: {rel}")
            self.assertFalse(rel.endswith("ed25519") or rel.endswith("ed25519.pub"), f"严禁跟踪 SSH 密钥: {rel}")
            self.assertNotIn(
                Path(rel).name,
                {"hosts.json", "admin.json", "site.json", "dnspod.json", "alert-config.json", "panel-prefs.json", "home-ui.json", "home.custom.html", "totp.json", "passkeys.json", "sessions.json", "audit.log.jsonl"},
                f"严禁跟踪凭据清单: {rel}",
            )

    def test_core_markdown_docs_have_zero_broken_relative_links(self):
        required_core = [
            PROJECT_ROOT / "README.md",
            PROJECT_ROOT / "LICENSE",
            PROJECT_ROOT / "docs" / "ARCHITECTURE.md",
            PROJECT_ROOT / "outputs" / "vps-control" / "README.md",
            PROJECT_ROOT / "outputs" / "使用说明.md",
        ]
        for doc in required_core:
            self.assertTrue(doc.is_file(), f"核心文档缺失: {doc.relative_to(PROJECT_ROOT)}")
        all_docs = sorted(
            p for p in PROJECT_ROOT.rglob("*.md")
            if ".git" not in p.parts and ".local" not in p.parts
        )
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        broken = []
        for doc in all_docs:
            text = re.sub(r"```.*?```", "", doc.read_text(encoding="utf-8"), flags=re.S)
            for match in link_re.finditer(text):
                target = match.group(1).strip()
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                file_part = target.split("#", 1)[0]
                if not file_part:
                    continue
                resolved = (doc.parent / file_part).resolve()
                if not resolved.exists():
                    broken.append(f"{doc.relative_to(PROJECT_ROOT)} -> {target}")
        self.assertEqual(broken, [], f"检测到文档死链: {broken}")

    def test_embedded_remote_python_scripts_parse_cleanly(self):
        work_dir = PROJECT_ROOT / "work"
        backup_dir = PROJECT_ROOT / "outputs" / "vps-backup"
        for extra_dir in (work_dir, backup_dir):
            if str(extra_dir) not in sys.path:
                sys.path.insert(0, str(extra_dir))
        import activate_certbot
        import deploy_docker_apps
        import harden_ssh
        import migrate_caddy_to_nginx
        import pull_infra_backups
        import tune_nginx_http2
        import update_panel
        import web_access

        for label, src in (
            ("update_panel.REPAIR_PERMISSIONS", update_panel.REPAIR_PERMISSIONS),
            ("update_panel.VERIFY_HELPERS", update_panel.VERIFY_HELPERS),
            ("update_panel.REMOTE", update_panel.REMOTE),
            ("harden_ssh.REMOTE", harden_ssh.REMOTE),
            ("web_access._PANEL", web_access._PANEL),
            ("web_access._GRANT", web_access._GRANT),
            ("activate_certbot.REMOTE_HEALTH_SCRIPT", activate_certbot.REMOTE_HEALTH_SCRIPT),
            ("activate_certbot.REMOTE_INFRA_ACTIVATE_SCRIPT", activate_certbot.REMOTE_INFRA_ACTIVATE_SCRIPT),
            ("activate_certbot.REMOTE_OLD_SOURCE_INFRA_DEACTIVATE_SCRIPT", activate_certbot.REMOTE_OLD_SOURCE_INFRA_DEACTIVATE_SCRIPT),
            ("activate_certbot.REMOTE_FINALIZE_MARKER_SCRIPT", activate_certbot.REMOTE_FINALIZE_MARKER_SCRIPT),
            ("pull_infra_backups.REMOTE_LIST_SCRIPT", pull_infra_backups.REMOTE_LIST_SCRIPT),
            ("pull_infra_backups.REMOTE_CAT_SCRIPT", pull_infra_backups.REMOTE_CAT_SCRIPT),
            ("tune_nginx_http2.REMOTE_INSPECT_SCRIPT", tune_nginx_http2.REMOTE_INSPECT_SCRIPT),
            ("tune_nginx_http2.REMOTE_APPLY_SCRIPT", tune_nginx_http2.REMOTE_APPLY_SCRIPT),
            ("tune_nginx_http2.REMOTE_ROLLBACK_SCRIPT", tune_nginx_http2.REMOTE_ROLLBACK_SCRIPT),
            ("migrate_caddy_to_nginx.REMOTE_INSPECT_SCRIPT", migrate_caddy_to_nginx.REMOTE_INSPECT_SCRIPT),
            ("migrate_caddy_to_nginx.REMOTE_APPLY_SCRIPT", migrate_caddy_to_nginx.REMOTE_APPLY_SCRIPT),
            ("migrate_caddy_to_nginx.REMOTE_ROLLBACK_SCRIPT", migrate_caddy_to_nginx.REMOTE_ROLLBACK_SCRIPT),
            ("deploy_docker_apps.REMOTE_INSPECT_SCRIPT", deploy_docker_apps.REMOTE_INSPECT_SCRIPT),
            ("deploy_docker_apps.REMOTE_APPLY_SCRIPT", deploy_docker_apps.REMOTE_APPLY_SCRIPT),
            ("deploy_docker_apps.REMOTE_ROLLBACK_SCRIPT", deploy_docker_apps.REMOTE_ROLLBACK_SCRIPT),
        ):
            with self.subTest(script=label):
                ast.parse(src, filename=label)

    def test_home_css_compatibility_and_theme_token_parity(self):
        home_css = (WEB_DIR / "home.css").read_text(encoding="utf-8")
        self.assertNotIn("light-dark(", home_css, "home.css 禁止使用旧版浏览器不兼容的 light-dark()")

        m_light = re.search(r":root\s*\{(.*?)\n\}", home_css, flags=re.S)
        m_media_dark = re.search(
            r"@media\s*\(\s*prefers-color-scheme\s*:\s*dark\s*\)\s*\{\s*:root:not\(\[data-theme=\"light\"\]\)\s*\{(.*?)\n  \}\n\}",
            home_css,
            flags=re.S,
        )
        m_attr_dark = re.search(r":root\[data-theme=\"dark\"\]\s*\{(.*?)\n\}", home_css, flags=re.S)
        self.assertIsNotNone(m_light, "home.css 缺少 :root 浅色默认 token 块")
        self.assertIsNotNone(m_media_dark, "home.css 缺少 prefers-color-scheme: dark 块")
        self.assertIsNotNone(m_attr_dark, "home.css 缺少 :root[data-theme=\"dark\"] 块")

        token_re = re.compile(r"^\s*(--[a-z0-9-]+)\s*:", re.M)
        light_tokens = set(token_re.findall(m_light.group(1)))
        media_dark_tokens = set(token_re.findall(m_media_dark.group(1)))
        attr_dark_tokens = set(token_re.findall(m_attr_dark.group(1)))

        self.assertGreater(len(media_dark_tokens), 15, "深色主题 token 数量异常偏少")
        self.assertEqual(
            media_dark_tokens,
            attr_dark_tokens,
            f"home.css 两处深色块 token 键漂移: diff={media_dark_tokens ^ attr_dark_tokens}",
        )
        self.assertTrue(
            media_dark_tokens.issubset(light_tokens),
            f"深色块存在未在 :root 浅色默认块定义的 token: {sorted(media_dark_tokens - light_tokens)}",
        )

    def test_home_static_assets_consistent_across_html_hosted_manifest_and_update_panel(self):
        home_html = (WEB_DIR / "home.html").read_text(encoding="utf-8")
        css_refs = re.findall(r'<link[^>]+rel="stylesheet"[^>]+href="(/[^"]+)"', home_html)
        js_refs = re.findall(r'<script[^>]+src="(/[^"]+)"', home_html)
        all_refs = css_refs + js_refs
        self.assertIn("/home.css", css_refs)
        self.assertIn("/home.js", js_refs)
        self.assertIn("/home-theme.js", js_refs)

        # Also enforce dark-theme token parity for style.css and hosted.css
        token_re = re.compile(r"(--[a-z0-9-]+)\s*:")
        for css_name in ("style.css", "hosted.css"):
            css_text = (WEB_DIR / css_name).read_text(encoding="utf-8")
            m_l = re.search(r":root\s*\{(.*?)\n\}", css_text, flags=re.S)
            m_ad = re.search(r':root\[data-theme="dark"\]\s*\{(.*?)\n\}', css_text, flags=re.S)
            m_md = re.search(
                r'@media\s*\(\s*prefers-color-scheme\s*:\s*dark\s*\)\s*\{\s*:root:not\(\[data-theme="light"\]\)\s*\{(.*?)\n  \}',
                css_text,
                flags=re.S,
            )
            self.assertIsNotNone(m_l, f"{css_name} 缺少 :root 默认块")
            self.assertIsNotNone(m_ad, f"{css_name} 缺少 :root[data-theme=\"dark\"] 块")
            self.assertIsNotNone(m_md, f"{css_name} 缺少 prefers-color-scheme: dark 块")
            ad_toks = set(token_re.findall(m_ad.group(1)))
            md_toks = set(token_re.findall(m_md.group(1)))
            self.assertEqual(ad_toks, md_toks, f"{css_name} 两处深色块 token 键漂移: {ad_toks ^ md_toks}")

        runtime_files = set(release_manifest.panel_runtime_files(CONTROL_DIR))
        hosted_src = (CONTROL_DIR / "hosted.py").read_text(encoding="utf-8")
        update_src = (PROJECT_ROOT / "work" / "update_panel.py").read_text(encoding="utf-8")
        for url in all_refs:
            rel_name = url.lstrip("/")
            self.assertTrue((WEB_DIR / rel_name).is_file(), f"home.html 引用的资源不存在: {url}")
            self.assertIn(f"web/{rel_name}", runtime_files, f"release_manifest 缺少主页资源: web/{rel_name}")
            self.assertIn(f'"{url}"', hosted_src, f"hosted.py 未托管主页静态资源: {url}")
            self.assertIn(f"'{url}'", update_src, f"work/update_panel.py 发布复验缺少主页静态资源: {url}")

    def test_restock_feature_completely_removed(self):
        self.assertFalse((PROJECT_ROOT / "outputs" / "vps-restock").exists(), "outputs/vps-restock 目录必须彻底移除")
        gi = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertNotIn("vps-restock", gi, ".gitignore 不得残留 vps-restock 白名单")
        tracked = set(subprocess.check_output(["git", "ls-files"], cwd=str(PROJECT_ROOT), text=True).splitlines())
        deleted = set(subprocess.check_output(["git", "ls-files", "--deleted"], cwd=str(PROJECT_ROOT), text=True).splitlines())
        active_files = sorted(tracked - deleted)
        self.assertEqual([p for p in active_files if "vps-restock" in p], [], "仓库不得保留任何 vps-restock 文件")
        banned = (
            "vps-restock", "watch_restock", "bark_url", "restock_status",
            "restock_run_now", "restock_test_push", "migrate_restock_service",
            "RESTOCK_FILES", "restock_staged", "radar-panel", "renderRadar",
            "radar-run-now", "radar-test-push", "radar-refresh",
        )
        scan_files = list(_production_py_files()) + sorted(p for p in WEB_DIR.iterdir() if p.is_file())
        leaks = []
        for path in scan_files:
            text = path.read_text(encoding="utf-8", errors="ignore")
            for token in banned:
                if token in text:
                    leaks.append(f"{path.relative_to(PROJECT_ROOT)}:{token}")
        self.assertEqual(leaks, [], f"生产代码或前端残留补货/Bark 引用: {leaks}")
        backup_src = (PROJECT_ROOT / "outputs" / "vps-backup" / "backup_offsite.py").read_text(encoding="utf-8")
        for svc in ("nginx", "vps-web", "vps-xray", "certbot.timer", "vps-route-tuning.service",
                    "docker", "nftables", "fail2ban", "unattended-upgrades", "infra-backup.timer"):
            self.assertIn(f"'{svc}'", backup_src, f"backup_offsite.py tracked_services 缺少现役服务: {svc}")
        self.assertNotIn("vps-restock.timer", backup_src)

    def test_rustdesk_feature_completely_removed(self):
        banned = (
            "rustdesk", "hbbs", "hbbr",
            "shadowrocket_rustdesk_bypass", "opt/infra/rustdesk",
            "21115", "21116", "21117", "21118", "21119",
        )
        scan_files = (
            list(_production_py_files())
            + sorted(p for p in WEB_DIR.iterdir() if p.is_file())
            + [PROJECT_ROOT / "outputs" / "Shadowrocket-精简分流.conf"]
        )
        leaks = []
        for path in scan_files:
            text = path.read_text(encoding="utf-8", errors="ignore").lower()
            for token in banned:
                if token in text:
                    leaks.append(f"{path.relative_to(PROJECT_ROOT)}:{token}")
        self.assertEqual(leaks, [], f"生产代码、前端或静态规则残留 RustDesk 引用: {leaks}")
        backup_src = (PROJECT_ROOT / "outputs" / "vps-backup" / "backup_offsite.py").read_text(encoding="utf-8")
        restore_src = (PROJECT_ROOT / "outputs" / "vps-backup" / "restore_service.py").read_text(encoding="utf-8")
        remote_src = (CONTROL_DIR / "remote.py").read_text(encoding="utf-8")
        migration_src = (CONTROL_DIR / "migration_ops.py").read_text(encoding="utf-8")
        for label, src in (
            ("backup_offsite.py", backup_src),
            ("restore_service.py", restore_src),
            ("remote.py", remote_src),
            ("migration_ops.py", migration_src),
        ):
            self.assertNotIn('"rd"', src, f"{label} 不得残留 rd 子域")
            self.assertNotIn("'rd'", src, f"{label} 不得残留 rd 子域")

    def test_vps_infra_templates_security_guard(self):
        infra_dir = PROJECT_ROOT / "outputs" / "vps-infra"
        self.assertTrue(infra_dir.is_dir(), "缺少标准模板目录 outputs/vps-infra")
        required = (
            "docker-compose.vaultwarden.yml",
            "backup-infra.sh.tmpl",
            "render_docker_app.py",
        )
        for fname in required:
            p = infra_dir / fname
            self.assertTrue(p.is_file(), f"缺少标准模板文件: outputs/vps-infra/{fname}")
            raw = p.read_text(encoding="utf-8")
            low = raw.lower()
            for forbidden in ("vps-restock", "rustdesk", "alt-svc", "h3=\":443\"", "0.0.0.0:18", "-----begin private key-----"):
                self.assertNotIn(forbidden, low, f"outputs/vps-infra/{fname} 命中安全禁词: {forbidden}")
        if str(infra_dir) not in sys.path:
            sys.path.insert(0, str(infra_dir))
        import render_docker_app as rda
        bundle = rda.render_preset("vaultwarden")
        self.assertNotIn("alt-svc", bundle["nginx_conf"].lower())
        self.assertIn("location ^~ /admin {\n        return 404;\n    }", bundle["nginx_conf"])
        self.assertIn("127.0.0.1:18000:80", bundle["compose_snippet"])
        ntfy_b = rda.render_preset("ntfy")
        self.assertIn('NTFY_AUTH_DEFAULT_ACCESS: "deny-all"', ntfy_b["compose_snippet"])
        self.assertIn('NTFY_ENABLE_SIGNUP: "false"', ntfy_b["compose_snippet"])
        self.assertIn("127.0.0.1:18081:80", ntfy_b["compose_snippet"])
        gc_b = rda.render_preset("goatcounter")
        self.assertIn("127.0.0.1:18082:8080", gc_b["compose_snippet"])
        self.assertNotIn("alt-svc", gc_b["nginx_conf"].lower())


if __name__ == "__main__":
    unittest.main()
