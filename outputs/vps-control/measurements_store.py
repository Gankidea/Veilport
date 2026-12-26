"""Persistent speedtest measurement history store with symlink checks, corruption tolerance, and stable IDs.

Layer 1 module: depends only on Python standard library and runtime_env.
"""
import hashlib
import json
import threading
from pathlib import Path

import runtime_env

MEASUREMENTS_FILENAME = "measurements.json"
DEVICE_MEASUREMENTS_FILENAME = "device-measurements.json"
MAX_RECORDS_PER_HOST = 50
_STORE_LOCK = threading.Lock()


def _ensure_safe_path(data_dir: Path, filename: str) -> Path:
    root = Path(data_dir)
    if root.is_symlink():
        raise ValueError("测速记录目录路径异常")
    path = root / filename
    if path.is_symlink():
        raise ValueError("测速记录文件路径异常")
    return path


def stable_record_id(record: dict) -> str:
    """Return existing record id or derive a deterministic content-based legacy id (never index-dependent)."""
    existing = record.get("id")
    if isinstance(existing, str) and existing.strip():
        return existing.strip()
    fingerprint_fields = {
        "host_id": record.get("host_id"),
        "tested_at": record.get("tested_at"),
        "source": record.get("source"),
        "entry_family": record.get("entry_family"),
        "entry_address": record.get("entry_address"),
        "exit_ip": record.get("exit_ip"),
        "tcp_connect_ms": record.get("tcp_connect_ms"),
        "download_single_mbps": record.get("download_single_mbps"),
        "download_parallel_mbps": record.get("download_parallel_mbps"),
        "upload_mbps": record.get("upload_mbps"),
    }
    raw = json.dumps(fingerprint_fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "legacy-" + hashlib.sha256(raw).hexdigest()[:12]


def _load_list(data_dir: Path, filename: str) -> list[dict]:
    path = _ensure_safe_path(data_dir, filename)
    if not path.is_file():
        return []
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(parsed, list):
        return []
    return [dict(item) for item in parsed if isinstance(item, dict)]


def _trim_per_host(records: list[dict], limit: int = MAX_RECORDS_PER_HOST) -> list[dict]:
    counts: dict[str, int] = {}
    trimmed: list[dict] = []
    for item in reversed(records):
        hid = str(item.get("host_id") or "")
        counts[hid] = counts.get(hid, 0) + 1
        if counts[hid] <= limit:
            trimmed.append(item)
    trimmed.reverse()
    return trimmed


def append_measurement(data_dir: Path, host_id: str, record: dict, *, limit: int = MAX_RECORDS_PER_HOST) -> list[dict]:
    with _STORE_LOCK:
        path = _ensure_safe_path(data_dir, MEASUREMENTS_FILENAME)
        history = _load_list(data_dir, MEASUREMENTS_FILENAME)
        entry = dict(record, host_id=host_id)
        entry["id"] = stable_record_id(entry)
        history.append(entry)
        trimmed = _trim_per_host(history, limit=limit)
        runtime_env.atomic_write_json(path, trimmed, mode=0o600, indent=2)
        return trimmed


def list_measurements(data_dir: Path, host_id: str, *, limit: int = MAX_RECORDS_PER_HOST) -> dict:
    with _STORE_LOCK:
        history = _load_list(data_dir, MEASUREMENTS_FILENAME)
        devices = _load_list(data_dir, DEVICE_MEASUREMENTS_FILENAME)
        host_items = []
        for item in history:
            if item.get("host_id") != host_id:
                continue
            rec = dict(item)
            rec["id"] = stable_record_id(rec)
            host_items.append(rec)
        device_items = [dict(m) for m in devices if m.get("host_id") == host_id]
        return {"measurements": host_items[-limit:], "device_measurements": device_items}


def delete_measurement(data_dir: Path, host_id: str, measurement_id: str) -> dict:
    target_id = str(measurement_id or "").strip()
    if not target_id:
        raise ValueError("缺少测速记录标识")
    with _STORE_LOCK:
        path = _ensure_safe_path(data_dir, MEASUREMENTS_FILENAME)
        history = _load_list(data_dir, MEASUREMENTS_FILENAME)
        kept = []
        removed = False
        for item in history:
            if item.get("host_id") == host_id and not removed:
                if stable_record_id(item) == target_id:
                    removed = True
                    continue
            kept.append(item)
        if not removed:
            raise ValueError("未找到对应的测速记录")
        runtime_env.atomic_write_json(path, kept, mode=0o600, indent=2)
    return list_measurements(data_dir, host_id)


def clear_measurements(data_dir: Path, host_id: str) -> dict:
    with _STORE_LOCK:
        path = _ensure_safe_path(data_dir, MEASUREMENTS_FILENAME)
        history = _load_list(data_dir, MEASUREMENTS_FILENAME)
        kept = [item for item in history if item.get("host_id") != host_id]
        runtime_env.atomic_write_json(path, kept, mode=0o600, indent=2)
    return list_measurements(data_dir, host_id)


def remove_host_measurements(data_dir: Path, host_id: str) -> None:
    """Safely prune a retired host's entries from measurements & device-measurements under _STORE_LOCK.

    Tolerates corrupted JSON or non-dict rows; unlinks the file when empty (matching retirement contract).
    Does not create missing files.
    """
    with _STORE_LOCK:
        for filename in (MEASUREMENTS_FILENAME, DEVICE_MEASUREMENTS_FILENAME):
            path = _ensure_safe_path(data_dir, filename)
            if not path.is_file():
                continue
            rows = _load_list(data_dir, filename)
            kept = [item for item in rows if isinstance(item, dict) and item.get("host_id") != host_id]
            if not kept:
                path.unlink(missing_ok=True)
            elif len(kept) != len(rows):
                runtime_env.atomic_write_json(path, kept, mode=0o600, indent=2)
