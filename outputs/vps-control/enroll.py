#!/usr/bin/env python3
"""交互式接入向导:全程在你自己的电脑操作,Mac 通过 SSH 连接 VPS 完成接入。

默认「初始密码」方式:Mac 用系统密码 SSH 登入,自动装钥、换钥重连,你无需去 VPS 端做任何事。
仅当 VPS 关闭了密码登录、且已预置你的公钥时,才用「仅公钥」方式(否则需在开通端预置,Mac 无法凭空登入)。
密码只经 getpass 内存传入,不落盘;指纹交互确认;私钥留本机。macOS/Linux/Windows 通用。
"""
import getpass
import platform
import sys

import app


def say(text=""):
    print(text, flush=True)


def flush_input():
    """丢弃终端里残留的输入(如阻塞期间乱按的回车),避免误答后续提问。"""
    try:
        import termios
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except (ImportError, OSError, ValueError, Exception):
        pass


def ask(prompt, default=""):
    flush_input()
    suffix = f"（默认 {default}）" if default else ""
    return input(f"{prompt}{suffix}: ").strip() or default


def read_block(prompt):
    flush_input()
    say(prompt)
    say("（粘贴开通资料后回车；或直接输入地址后回车）")
    try:
        first = input()
    except EOFError:
        return ""
    if platform.system() == "Windows" or not getattr(sys.stdin, "isatty", lambda: False)():
        return first.strip()
    # 捕获「粘贴爆发」：整段粘贴的多行会瞬间进入终端输入缓冲，一次读全；
    # 手动输入单行回车后不再有输入，即结束。避免"按两次回车"的卡顿。
    import select
    lines = [first]
    while True:
        try:
            ready, _, _ = select.select([sys.stdin], [], [], 0.35)
        except (OSError, ValueError):
            break
        if not ready:
            break
        try:
            lines.append(input())
        except EOFError:
            break
    return "\n".join(line.strip() for line in lines if line.strip())


def confirm(prompt, default_yes=None):
    """统一要求输入 y 或 n(不再用回车当是),并在每次提问前清掉残留缓冲。"""
    while True:
        flush_input()
        answer = input(f"{prompt} [y/n]: ").strip().lower()
        if answer in ("y", "yes", "是"):
            return True
        if answer in ("n", "no", "否"):
            return False
        say("  请输入 y（是）或 n（否）。")


def parse_target(raw):
    try:
        parsed = app.parse_vps_text(raw)
    except ValueError:
        parsed = {}
    if parsed.get("host"):
        return (parsed["host"], str(parsed.get("port") or "22"), parsed.get("user") or "root",
                parsed.get("bandwidth_mbps"), parsed.get("password") or "")
    head, _, tail = raw.partition(":")
    return head.strip(), (tail.strip() if tail.strip().isdigit() else "22"), "root", None, ""


def enroll():
    say("=" * 56)
    say("  VPS 接入向导 — 你在本机操作,Mac 通过 SSH 连接 VPS")
    say("=" * 56)
    say("全程在这台电脑完成;网站和节点最终跑在 VPS 上。\n")

    raw = read_block("① 输入 SSH 地址,或粘贴商家开通资料（含地址/端口/用户/密码）")
    if not raw:
        say("未输入内容，已退出。")
        return 1
    host, port, user, bandwidth, pw_hint = parse_target(raw)
    say(f"\n识别到：地址 {host} · 端口 {port} · 用户 {user}")
    if not confirm("确认以上信息？"):
        previous_host = host
        host = ask("SSH 地址", host)
        if host != previous_host:
            bandwidth = None
        port = ask("SSH 端口", port)
        user = ask("SSH 用户", user)

    windows = platform.system() == "Windows"
    say("\n② 接入方式")
    say("  1 = 初始密码：Mac 用系统密码 SSH 登入，自动装钥、换钥、登记，你无需去 VPS 端操作（推荐）")
    say("  2 = 仅公钥：VPS 关闭了密码（旧机），自动用本机已保存的管理私钥接入")
    mode = ask("请选择", "2" if windows else "1")
    use_password = (mode != "2") and not windows
    if windows:
        say("  Windows 本机用公钥(2):自动查找本机私钥,或生成后需在开通端预置。")
    password = ""
    if use_password:
        flush_input()
        password = pw_hint or getpass.getpass("系统密码（隐藏输入，不保存）: ")

    say("\n③ 核对服务器指纹（正在扫描，最多约 15 秒…）")
    target = {"host": host, "port": int(port), "user": user}
    try:
        scan = app.scan_host_fingerprint(dict(target))
    except (ValueError, OSError, RuntimeError) as error:
        say("  扫描失败: " + str(error))
        return 1
    say("  主机指纹: " + scan["fingerprint"])
    say("  单次扫描无法独立证明身份，请核对地址后确认首次信任。")
    if not confirm("确认首次信任此指纹？", default_yes=False):
        say("未确认指纹，已中止（不发送密码、不装钥）。")
        return 1

    def locate_key():
        say("  正在本机查找能连上这台 VPS 的管理私钥（.local/keys 与 ~/.ssh，规律命名 key-*/id_*）…")
        try:
            with app.retirement.inventory_lock(app):
                return app.auto_locate_key(dict(target), scan["fingerprint"])
        except (ValueError, OSError, RuntimeError) as error:
            say("  查找私钥失败: " + str(error))
            return None

    identity = ""
    if not use_password:
        identity = locate_key() or ""
        if identity:
            say("  已在本机找到可用管理私钥,自动使用：" + identity.split("/")[-1])
        else:
            try:
                with app.retirement.inventory_lock(app):
                    generated = app.generate_host_key(host)
            except (OSError, ValueError, RuntimeError) as error:
                say("生成密钥未完成，" + str(error))
                return 1
            identity = generated["identity"]
            say("\n本机没有能连上这台 VPS 的私钥。若它是你接入过的旧机,私钥通常在本机(.local/keys 或 ~/.ssh),请确认。")
            say("否则只能在 VPS 开通端预置这行公钥（唯一方式，Mac 无法凭空登入）：")
            say("  " + generated["public_key"])
            if ask("预置好后按回车继续（q 取消）", "").lower() == "q":
                say("已取消。")
                return 1

    say("\n④ 连接并接入（正在连接、装钥、换钥、登记，最多约 30 秒…）")
    def do_manage(ident, pw):
        candidate = {"host": host, "port": int(port), "user": user, "bandwidth_mbps": bandwidth,
                     "identity": ident, "password": pw,
                     "host_key_fingerprint": scan["fingerprint"],
                     "fingerprint_source": "scan", "trust_on_first_use": True}
        role = "add"
        try:
            r = app.enrollment_sites().get("role", "add")
            role = r if r in ("first", "add") else "add"
        except Exception:
            pass
        with app.retirement.inventory_lock(app):
            return app.manage_hosts({"host": candidate, "enrollment_role": role})

    try:
        result = do_manage(identity, password)
    except app.SSHPasswordUnavailable:
        say("  这台 VPS 关闭了密码登录（旧机），正在本机查找已保存的管理私钥…")
        found = locate_key()
        if not found:
            say("  本机没有能连上它的私钥。SSH 必须有钥匙或密码——")
            say("  请在 VPS 开通端预置公钥，或让商家把公钥注入该现有实例。")
            return 1
        say("  已在本机找到可用管理私钥(" + found.split("/")[-1] + "),自动用它接入,无需预置。")
        try:
            result = do_manage(found, "")
        except (ValueError, RuntimeError, OSError) as error:
            say("接入未完成: " + str(error))
            return 1
    except (ValueError, RuntimeError, OSError) as error:
        say("接入未完成: " + str(error))
        say("若为中断，面板会保留待确认记录，可重连或核对后清理。")
        return 1
    added = result["hosts"][-1]
    say(f"\n✓ 接入成功：{added['name']}（{added['host']}）")

    say("\n⑤ 部署节点并验证出口（正在安装，首次可能需要几分钟…）")
    if confirm("现在部署节点？"):
        try:
            app.action({"host_id": added["id"], "action": "install"})
            node = app.ssh_run(added, {"action": "status"})["node"]
            trace = app.probe(node, expected_exit=added["host"])
            ok = trace.get("exit_matches")
            say(f"  观察出口 {trace.get('exit_ip')} · 预期 {trace.get('expected_exit')} · {'一致 ✓' if ok else '不一致，请核对 NAT/多地址/配置后重试'}")
        except (ValueError, RuntimeError, OSError) as error:
            say("  部署/验证未完成: " + str(error))
            say("  可在面板「运行概览」重试部署与出口验证。")

    # ⑥ 授权公网网站管理这台 VPS 的节点/订阅(可选,需本机已有建站主机)
    try:
        sites = app.enrollment_sites().get("sites", [])
    except Exception:
        sites = []
    if sites:
        say("\n⑥ 授权公网网站管理(可选)")
        if confirm("是否让已建站的公网网站管理这台 VPS 的节点/订阅？", default_yes=False):
            website = sites[0]
            if len(sites) > 1:
                say("  本机有多个已建站主机：")
                for i, s in enumerate(sites, 1):
                    say(f"    {i}. {app.host_by_id(s)['name']}（{s}）")
                idx = ask("选择网站编号", "1")
                try:
                    website = sites[int(idx) - 1]
                except (ValueError, IndexError):
                    website = sites[0]
            say("  正在授权:网站用独立、限来源 IP、长期有效的钥接入这台 VPS…")
            try:
                with app.retirement.inventory_lock(app):
                    r = app.action({"host_id": website, "action": "grant_web_access",
                                    "args": {"target_id": added["id"]}})
                if r.get("authorized"):
                    say("  ✓ 已授权。网站可长期管理这台 VPS 的节点/订阅（限来源 IP）；如需停止，在 Mac 面板「备份与迁移」撤销。")
                else:
                    say("  网站授权未完成: " + str(r.get("error", r)))
            except (ValueError, RuntimeError, OSError) as error:
                say("  网站授权失败: " + str(error))
                say("  本机接入已保存,不受影响;可在 Mac 面板「备份与迁移 → 授权网站接入目标 VPS」重试。")
    else:
        say("\n（本机清单里没有已建站的网站,这次先不授权网站管理;需要时在面板「备份与迁移」操作。）")

    say("\n完成。只作网络订阅的 VPS 到此即可长期使用（节点常驻，无 24 小时限制）。")
    say("如需关闭 VPS 的 SSH 密码登录（装钥成功后更安全），运行 work/harden_ssh.py。")
    say("首台建站/授权网站/分配订阅/迁移/退役都在面板「备份与迁移」按指引操作。")
    return 0


def main():
    try:
        return enroll()
    except KeyboardInterrupt:
        say("\n已取消。")
        return 130
    except EOFError:
        say("\n输入结束，已退出。")
        return 0


if __name__ == "__main__":
    sys.exit(main())
