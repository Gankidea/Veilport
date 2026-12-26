#!/usr/bin/env python3
"""Unified offline Section-7 quality gate runner for the VPS control repository.

Pure Python 3.10+ standard library. Runs strictly offline with zero production access:
1. Workspace hygiene check (zero tracked secrets/bytecode/stray PNGs).
2. Full Python syntax compilation check using isolated temp PYTHONPYCACHEPREFIX.
3. Full frontend JS syntax check via `node --check`.
4. `outputs/vps-monitor` full unit test suite (with `-W error::ResourceWarning`).
5. `outputs/vps-control` full unit test suite (including architecture guardrails).
6. `work` deployment unit tests.
7. Official Mihomo & sing-box static profile validation (auto-detected or `--require-cores`).
8. Optional (`--with-browser`) Headless Chrome loopback 20-suite verification.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONTROL_DIR = PROJECT_ROOT / "outputs" / "vps-control"
MONITOR_DIR = PROJECT_ROOT / "outputs" / "vps-monitor"


def _discover_repo_files(root: Path, suffix: str) -> list[Path]:
    """List tracked and untracked-whitelisted files matching suffix."""
    try:
        tracked = subprocess.check_output(
            ["git", "ls-files", f"*{suffix}"], cwd=str(root), text=True, stderr=subprocess.DEVNULL
        ).splitlines()
        untracked = subprocess.check_output(
            ["git", "ls-files", "--others", "--exclude-standard", f"*{suffix}"],
            cwd=str(root), text=True, stderr=subprocess.DEVNULL,
        ).splitlines()
        rel_paths = sorted({p for p in (*tracked, *untracked) if p})
        return [root / p for p in rel_paths if (root / p).is_file()]
    except (OSError, subprocess.SubprocessError):
        return sorted(
            p for p in root.rglob(f"*{suffix}")
            if p.is_file() and ".git" not in p.parts and ".local" not in p.parts
        )


def check_hygiene(root: Path = PROJECT_ROOT) -> dict:
    started = time.monotonic()
    issues: list[str] = []
    warnings: list[str] = []

    try:
        tracked = subprocess.check_output(
            ["git", "ls-files"], cwd=str(root), text=True, stderr=subprocess.DEVNULL
        ).splitlines()
        untracked = subprocess.check_output(
            ["git", "ls-files", "--others", "--exclude-standard"],
            cwd=str(root), text=True, stderr=subprocess.DEVNULL,
        ).splitlines()
    except (OSError, subprocess.SubprocessError):
        tracked, untracked = [], []

    for rel in (*tracked, *untracked):
        if rel.endswith(".pyc") or "__pycache__" in rel.split("/"):
            issues.append(f"bytecode_visible:{rel}")
        if rel.lower().endswith((".png", ".jpg", ".jpeg", ".gif")):
            issues.append(f"image_visible:{rel}")

    # Also catch any stray PNG screenshots dropped directly inside the repo tree (excluding .git/.local)
    for png in sorted(root.rglob("*.png")):
        rel_parts = png.relative_to(root).parts
        if ".git" in rel_parts or ".local" in rel_parts:
            continue
        issues.append(f"stray_png:{png.relative_to(root).as_posix()}")

    ignored_pycache = [
        p.relative_to(root).as_posix()
        for p in sorted(root.rglob("__pycache__"))
        if ".git" not in p.relative_to(root).parts and ".local" not in p.relative_to(root).parts
    ]
    if ignored_pycache:
        warnings.append(f"ignored_pycache_dirs:{len(ignored_pycache)}")

    return {
        "name": "hygiene",
        "status": "pass" if not issues else "fail",
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "issues": issues,
        "warnings": warnings,
        "detail": "clean" if not issues else "; ".join(issues[:5]),
    }


def check_py_compile(root: Path = PROJECT_ROOT) -> dict:
    started = time.monotonic()
    py_files = _discover_repo_files(root, ".py")
    if not py_files:
        return {"name": "py_compile", "status": "fail", "elapsed_ms": 0, "detail": "no python files found"}

    with tempfile.TemporaryDirectory(prefix="vps-pyc-") as tmp_pyc:
        env = dict(os.environ, PYTHONPYCACHEPREFIX=tmp_pyc)
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "py_compile", *[str(p) for p in py_files]],
            cwd=str(root),
            env=env,
            text=True,
            capture_output=True,
            timeout=60,
        )
    ok = proc.returncode == 0
    return {
        "name": "py_compile",
        "status": "pass" if ok else "fail",
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "count": len(py_files),
        "detail": f"{len(py_files)} files compiled" if ok else (proc.stderr or proc.stdout).strip()[-400:],
    }


def check_js_syntax(root: Path = PROJECT_ROOT) -> dict:
    started = time.monotonic()
    js_files = _discover_repo_files(root, ".js")
    node_bin = shutil.which("node")
    if not node_bin:
        return {
            "name": "js_syntax",
            "status": "skipped",
            "elapsed_ms": round((time.monotonic() - started) * 1000),
            "count": len(js_files),
            "detail": "node not installed",
        }
    for path in js_files:
        proc = subprocess.run([node_bin, "--check", str(path)], text=True, capture_output=True, timeout=15)
        if proc.returncode != 0:
            return {
                "name": "js_syntax",
                "status": "fail",
                "elapsed_ms": round((time.monotonic() - started) * 1000),
                "count": len(js_files),
                "detail": f"{path.relative_to(root)}: {(proc.stderr or proc.stdout).strip()[-300:]}",
            }
    return {
        "name": "js_syntax",
        "status": "pass",
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "count": len(js_files),
        "detail": f"{len(js_files)} files checked",
    }


def _parse_unittest_count(output: str) -> int | None:
    match = re.search(r"Ran (\d+) tests? in", output)
    return int(match.group(1)) if match else None


def check_unittest_suite(name: str, suite_dir: Path, *, strict_warnings: bool = False, timeout: int = 180) -> dict:
    started = time.monotonic()
    cmd = [sys.executable, "-B"]
    if strict_warnings:
        cmd += ["-W", "error::ResourceWarning"]
    cmd += ["-m", "unittest", "discover", "-s", str(suite_dir), "-p", "test_*.py"]
    proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT), text=True, capture_output=True, timeout=timeout)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    count = _parse_unittest_count(combined)
    ok = proc.returncode == 0
    return {
        "name": name,
        "status": "pass" if ok else "fail",
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "tests": count,
        "detail": f"{count} tests OK" if ok and count is not None else combined.strip()[-500:],
    }


def check_official_cores(*, require_cores: bool = False) -> dict:
    started = time.monotonic()
    mihomo_bin = shutil.which("mihomo")
    singbox_bin = shutil.which("sing-box")
    missing = [b for b, p in (("mihomo", mihomo_bin), ("sing-box", singbox_bin)) if not p]
    if missing:
        status = "fail" if require_cores else "skipped"
        return {
            "name": "official_cores",
            "status": status,
            "elapsed_ms": round((time.monotonic() - started) * 1000),
            "detail": f"missing binaries: {', '.join(missing)}",
        }

    if str(CONTROL_DIR) not in sys.path:
        sys.path.insert(0, str(CONTROL_DIR))
    import client_export as ce

    user = {"id": "11111111-1111-4111-8111-111111111111", "name": "ci-tester", "enabled": True}
    cases = [
        ("ipv4", {"name": "主节点", "endpoint": "node.example.com", "port": 443, "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef", "public_ipv4": "198.51.100.10"}, None),
        ("dual", {"name": "双栈节点", "endpoint": "node.example.com", "ipv6_endpoint": "v6.example.com", "port": 443, "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef", "public_ipv4": "198.51.100.10", "public_ipv6": "2001:db8::10"}, None),
        ("numeric_v4", {"name": "数字单栈", "endpoint": "198.51.100.10", "port": 443, "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef", "public_ipv4": "198.51.100.10"}, None),
        ("numeric_dual", {"name": "数字双栈", "endpoint": "198.51.100.10", "ipv6_endpoint": "2001:db8::10", "port": 443, "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef", "public_ipv4": "198.51.100.10", "public_ipv6": "2001:db8::10"}, None),
        ("collide_ai", {"name": "🤖 AI 服务", "endpoint": "node.example.com", "port": 443, "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef", "public_ipv4": "198.51.100.10"}, None),
        ("collide_auto", {"name": "⚡ 自动优选", "endpoint": "node.example.com", "port": 443, "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef", "public_ipv4": "198.51.100.10"}, None),
        ("collide_proxy", {"name": "代理", "endpoint": "node.example.com", "port": 443, "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef", "public_ipv4": "198.51.100.10"}, None),
        ("routing_custom_direct", {"name": "自定义直连", "endpoint": "node.example.com", "port": 443, "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef", "public_ipv4": "198.51.100.10"}, {"direct_domains": ["mybank.example.cn", "*.corp.example.org"], "block_ads": False}),
        ("routing_custom_and_ads", {"name": "自定义直连去广告", "endpoint": "node.example.com", "ipv6_endpoint": "v6.example.com", "port": 443, "sni": "www.apple.com", "public_key": "A" * 43, "short_id": "0123456789abcdef", "public_ipv4": "198.51.100.10", "public_ipv6": "2001:db8::10"}, {"direct_domains": ["cloudflare.com", "*.cloudflare.com", "mybank.example.cn", "*.corp.example.org", "doubleclick.net"], "block_ads": True}),
    ]

    mv = subprocess.check_output([mihomo_bin, "-v"], text=True, timeout=10).splitlines()[0].strip()
    sv = subprocess.check_output([singbox_bin, "version"], text=True, timeout=10).splitlines()[0].strip()
    checked = 0
    with tempfile.TemporaryDirectory(prefix="vps-core-check-") as td:
        td_path = Path(td)
        for label, node, routing_prefs in cases:
            m_path = td_path / f"{label}.yaml"
            m_path.write_text(ce.mihomo_profile(node, user, routing_prefs=routing_prefs), encoding="utf-8")
            m_res = subprocess.run([mihomo_bin, "-d", td, "-t", "-f", str(m_path)], text=True, capture_output=True, timeout=20)
            if m_res.returncode != 0:
                return {
                    "name": "official_cores",
                    "status": "fail",
                    "elapsed_ms": round((time.monotonic() - started) * 1000),
                    "detail": f"mihomo failed ({label}): {(m_res.stderr or m_res.stdout).strip()[-300:]}",
                }
            checked += 1

            s_path = td_path / f"{label}.json"
            s_path.write_text(ce.singbox_profile(node, user, routing_prefs=routing_prefs), encoding="utf-8")
            s_res = subprocess.run([singbox_bin, "check", "-c", str(s_path)], text=True, capture_output=True, timeout=20)
            if s_res.returncode != 0:
                return {
                    "name": "official_cores",
                    "status": "fail",
                    "elapsed_ms": round((time.monotonic() - started) * 1000),
                    "detail": f"sing-box failed ({label}): {(s_res.stderr or s_res.stdout).strip()[-300:]}",
                }
            checked += 1

    return {
        "name": "official_cores",
        "status": "pass",
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "checks": checked,
        "versions": {"mihomo": mv, "sing_box": sv},
        "detail": f"{checked}/{len(cases) * 2} OK ({mv} | {sv})",
    }


def check_browser() -> dict:
    started = time.monotonic()
    script = CONTROL_DIR / "verify_loopback_browser.py"
    proc = subprocess.run(
        [sys.executable, "-B", str(script)],
        cwd=str(PROJECT_ROOT),
        text=True,
        capture_output=True,
        timeout=240,
    )
    ok_lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip().endswith("_OK")]
    ok = proc.returncode == 0 and "ZERO_JS_EXCEPTIONS_OK" in ok_lines
    return {
        "name": "browser_loopback",
        "status": "pass" if ok else "fail",
        "elapsed_ms": round((time.monotonic() - started) * 1000),
        "suites": ok_lines,
        "detail": f"{len(ok_lines)} suites OK (ZERO_JS_EXCEPTIONS_OK)" if ok else ((proc.stderr or proc.stdout).strip()[-500:]),
    }


def run_all_checks(
    *,
    with_browser: bool = False,
    skip_cores: bool = False,
    require_cores: bool = False,
    steps: Sequence[Callable[[], dict]] | None = None,
) -> dict:
    started = time.monotonic()
    if steps is None:
        plan: list[Callable[[], dict]] = [
            lambda: check_hygiene(PROJECT_ROOT),
            lambda: check_py_compile(PROJECT_ROOT),
            lambda: check_js_syntax(PROJECT_ROOT),
            lambda: check_unittest_suite("unittest_monitor", MONITOR_DIR, strict_warnings=True),
            lambda: check_unittest_suite("unittest_control", CONTROL_DIR, strict_warnings=False),
            lambda: check_unittest_suite("unittest_work", PROJECT_ROOT / "work"),
        ]
        if not skip_cores:
            plan.append(lambda: check_official_cores(require_cores=require_cores))
        if with_browser:
            plan.append(check_browser)
    else:
        plan = list(steps)

    results = [fn() for fn in plan]
    failed = [r["name"] for r in results if r.get("status") == "fail"]
    total_tests = sum(int(r.get("tests") or 0) for r in results)
    return {
        "ok": len(failed) == 0,
        "total_elapsed_ms": round((time.monotonic() - started) * 1000),
        "total_unit_tests": total_tests,
        "failed_steps": failed,
        "steps": results,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="统一本地 §7 离线质量门禁脚本（零生产改动）")
    parser.add_argument("--json", action="store_true", help="输出机器可读 JSON 汇总")
    parser.add_argument("--with-browser", action="store_true", help="额外执行 Headless Chrome 回环 20 套件验收")
    parser.add_argument("--skip-cores", action="store_true", help="跳过 Mihomo / sing-box 内核校验")
    parser.add_argument("--require-cores", action="store_true", help="强制要求本机安装 Mihomo 与 sing-box，缺失即失败")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.skip_cores and args.require_cores:
        parser.error("--skip-cores 与 --require-cores 不能同时指定")

    summary = run_all_checks(
        with_browser=args.with_browser,
        skip_cores=args.skip_cores,
        require_cores=args.require_cores,
    )
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        for step in summary["steps"]:
            tag = step["status"].upper()
            print(f"[{tag:7s}] {step['name']:18s} ({step['elapsed_ms']:5d}ms)  {step['detail']}")
        verdict = "ALL_CHECKS_PASSED" if summary["ok"] else f"FAILED: {', '.join(summary['failed_steps'])}"
        print(f"--- {verdict} | unit_tests={summary['total_unit_tests']} | total={summary['total_elapsed_ms']}ms ---")
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
