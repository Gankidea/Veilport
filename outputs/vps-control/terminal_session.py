"""Embedded local PTY terminal session running the fixed enroll.py wizard.

Layer 1 module: local-only, never imported by hosted.py.
"""
import os
import platform
import signal
import subprocess
import sys
import threading

import runtime_env

# Single active embedded terminal session state (shared via app.TERMINAL re-export).
MAX_BUFFER_CHARS = 262144
TERMINAL = {"proc": None, "master": None, "buffer": "", "base_offset": 0, "alive": False}
TERMINAL_LOCK = threading.Lock()


def _terminal_process_alive():
    p = TERMINAL["proc"]
    return p is not None and p.poll() is None


def _terminal_cleanup():
    """结束并回收当前会话(杀整组,含 enroll.py 派生的 ssh 子进程),释放 PTY。"""
    p = TERMINAL["proc"]
    if p is not None and p.poll() is None:
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGTERM)
        except (OSError, ProcessLookupError):
            try:
                p.terminate()
            except OSError:
                pass
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGKILL)
            except (OSError, ProcessLookupError):
                pass
    if TERMINAL["master"] is not None:
        try:
            os.close(TERMINAL["master"])
        except OSError:
            pass
    TERMINAL.update(proc=None, master=None, base_offset=0, alive=False)


def terminal_start(base_dir=None):
    if platform.system() == "Windows":
        raise ValueError("Windows 请用网页表单,或双击 接入VPS.bat 运行向导")
    import pty
    root = base_dir if base_dir is not None else runtime_env.BASE
    with TERMINAL_LOCK:
        if _terminal_process_alive():
            raise ValueError("终端会话已在运行,请先停止")
        _terminal_cleanup()  # 回收上次已退出但未清理的会话(避免"已在运行")
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            [sys.executable, "-u", str(root / "enroll.py")],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            close_fds=True,
            start_new_session=True,
        )
        os.close(slave)
        TERMINAL.update(proc=proc, master=master, buffer="", base_offset=0, alive=True)

        def reader(fd_num):
            while True:
                try:
                    data = os.read(fd_num, 4096)
                except OSError:
                    break
                if not data:
                    break
                chunk = data.decode("utf-8", "replace")
                with TERMINAL_LOCK:
                    if TERMINAL["master"] != fd_num:
                        break
                    buf = TERMINAL["buffer"] + chunk
                    if len(buf) > MAX_BUFFER_CHARS:
                        drop = len(buf) - MAX_BUFFER_CHARS
                        TERMINAL["buffer"] = buf[drop:]
                        TERMINAL["base_offset"] += drop
                    else:
                        TERMINAL["buffer"] = buf
            with TERMINAL_LOCK:
                if TERMINAL["master"] == fd_num:
                    TERMINAL["alive"] = False

        threading.Thread(target=reader, args=(master,), daemon=True).start()
        return {"started": True}


def terminal_poll(offset):
    with TERMINAL_LOCK:
        # 主进程一旦退出即视为结束(即便有残留子进程占着 PTY),让前端可重新开始
        if TERMINAL["proc"] is not None and TERMINAL["proc"].poll() is not None:
            TERMINAL["alive"] = False
        base = int(TERMINAL.get("base_offset", 0))
        buf = TERMINAL["buffer"]
        end_offset = base + len(buf)
        req = max(base, min(int(offset), end_offset))
        return {"output": buf[req - base:], "offset": end_offset, "alive": TERMINAL["alive"]}


def terminal_input(data):
    with TERMINAL_LOCK:
        if not TERMINAL["alive"] or TERMINAL["master"] is None or not _terminal_process_alive():
            raise ValueError("终端会话未运行")
        fd_num = TERMINAL["master"]
        try:
            os.write(fd_num, str(data).encode())
        except OSError as error:
            raise ValueError("终端会话已结束") from error
    return {"sent": True}


def terminal_stop():
    with TERMINAL_LOCK:
        _terminal_cleanup()
    return {"stopped": True}
