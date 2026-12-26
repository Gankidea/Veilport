#!/usr/bin/env python3
"""Multi-observer outage quorum, single-master failover lease lock (fencing token), and cutover gates.

Pure Python 3.10+ standard library module. Designed for independent monitoring executors
to prevent false-positive failovers and split-brain dual-primary takeovers.
"""
from __future__ import annotations

import abc
import argparse
import contextlib
import datetime as dt
import fcntl
import json
import math
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Iterator, Sequence

DEFAULT_MAX_OBSERVATION_AGE_SEC = 300.0
DEFAULT_FUTURE_SKEW_SEC = 60.0
DEFAULT_MIN_QUORUM = 2
DEFAULT_MIN_RATIO = 0.5
DEFAULT_TTL_SEC = 300.0
DEFAULT_MAX_BACKUP_AGE_SEC = 36 * 3600.0
HISTORY_LIMIT = 20


def _validate_finite_float(
    value: object,
    label: str,
    *,
    positive: bool = False,
    non_negative: bool = False,
    min_val: float | None = None,
    max_val: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} 必须为有限数值")
    val = float(value)
    if not math.isfinite(val):
        raise ValueError(f"{label} 不能为 NaN 或无穷大")
    if positive and val <= 0.0:
        raise ValueError(f"{label} 必须 > 0")
    if non_negative and val < 0.0:
        raise ValueError(f"{label} 必须 >= 0")
    if min_val is not None and val < min_val:
        raise ValueError(f"{label} 不能小于 {min_val}")
    if max_val is not None and val > max_val:
        raise ValueError(f"{label} 不能大于 {max_val}")
    return val


def _parse_timestamp(raw: object) -> float | None:
    """Parse UNIX epoch seconds or ISO-8601 timestamp into UTC epoch seconds."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        return val if math.isfinite(val) and val > 0 else None
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = dt.datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.timestamp()
    return None


def _atomic_write_json(path: Path, data: dict, *, mode: int = 0o600) -> None:
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"拒绝写入符号链接文件: {path}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def evaluate_quorum(
    observations: Sequence[dict],
    *,
    now: float | None = None,
    max_observation_age_sec: float = DEFAULT_MAX_OBSERVATION_AGE_SEC,
    min_quorum: int = DEFAULT_MIN_QUORUM,
    min_ratio: float = DEFAULT_MIN_RATIO,
    max_future_skew_sec: float = DEFAULT_FUTURE_SKEW_SEC,
) -> dict:
    """Aggregate multi-observer reports into a fail-closed outage quorum decision."""
    if isinstance(min_quorum, bool) or not isinstance(min_quorum, int) or min_quorum < 1:
        raise ValueError("min_quorum 必须 >= 1")
    min_ratio = _validate_finite_float(min_ratio, "min_ratio", positive=True, max_val=1.0)
    max_observation_age_sec = _validate_finite_float(max_observation_age_sec, "max_observation_age_sec", positive=True)
    max_future_skew_sec = _validate_finite_float(max_future_skew_sec, "max_future_skew_sec", non_negative=True)

    current_ts = _validate_finite_float(time.time() if now is None else now, "now", positive=True)
    latest_by_observer: dict[str, tuple[float, dict]] = {}
    ignored_count = 0

    for item in observations:
        if not isinstance(item, dict):
            ignored_count += 1
            continue
        obs_id = item.get("observer_id")
        if not isinstance(obs_id, str) or not obs_id.strip():
            ignored_count += 1
            continue
        obs_id = obs_id.strip()
        ts = _parse_timestamp(item.get("observed_at"))
        if ts is None:
            ignored_count += 1
            continue
        prev = latest_by_observer.get(obs_id)
        if prev is None or ts >= prev[0]:
            latest_by_observer[obs_id] = (ts, item)

    fresh_observers: list[str] = []
    stale_observers: list[str] = []
    future_skew_observers: list[str] = []
    reachable_observers: list[str] = []
    confirmed_observers: list[str] = []
    unconfirmed_observers: list[str] = []
    target_health_reports: dict[str, bool] = {}

    for obs_id in sorted(latest_by_observer):
        ts, item = latest_by_observer[obs_id]
        age = current_ts - ts
        if age < -max_future_skew_sec:
            future_skew_observers.append(obs_id)
            continue
        if age > max_observation_age_sec:
            stale_observers.append(obs_id)
            continue

        fresh_observers.append(obs_id)
        source_reachable = item.get("source_reachable")
        outage_confirmed = item.get("outage_confirmed") is True
        target_healthy = item.get("target_healthy")
        if isinstance(target_healthy, bool):
            target_health_reports[obs_id] = target_healthy

        if source_reachable is True:
            reachable_observers.append(obs_id)
        elif outage_confirmed:
            confirmed_observers.append(obs_id)
        else:
            unconfirmed_observers.append(obs_id)

    fresh_count = len(fresh_observers)
    confirmed_count = len(confirmed_observers)
    ratio = (confirmed_count / fresh_count) if fresh_count > 0 else 0.0

    reasons: list[str] = []
    if reachable_observers:
        reasons.append("source_reported_reachable")
    if fresh_count == 0:
        reasons.append("no_fresh_observations")
    if confirmed_count < min_quorum:
        reasons.append("quorum_count_not_met")
    if fresh_count > 0 and ratio < min_ratio:
        reasons.append("quorum_ratio_not_met")

    quorum_reached = (
        not reachable_observers
        and fresh_count > 0
        and confirmed_count >= min_quorum
        and ratio >= min_ratio
    )

    return {
        "quorum_reached": quorum_reached,
        "evaluated_at": current_ts,
        "fresh_count": fresh_count,
        "confirmed_count": confirmed_count,
        "confirm_ratio": round(ratio, 4),
        "min_quorum": min_quorum,
        "min_ratio": min_ratio,
        "max_observation_age_sec": max_observation_age_sec,
        "fresh_observers": fresh_observers,
        "confirmed_observers": confirmed_observers,
        "unconfirmed_observers": unconfirmed_observers,
        "reachable_observers": reachable_observers,
        "stale_observers": stale_observers,
        "future_skew_observers": future_skew_observers,
        "ignored_count": ignored_count,
        "target_health_reports": target_health_reports,
        "reasons": reasons,
    }


class LockStore(abc.ABC):
    """Pluggable backing store for single-master failover lease state."""

    @contextlib.contextmanager
    @abc.abstractmethod
    def transaction(self) -> Iterator[None]:
        """Serialize read-modify-write operations on the lock state."""
        raise NotImplementedError

    @abc.abstractmethod
    def load(self) -> dict | None:
        """Load persisted lock state, or None when uninitialized."""
        raise NotImplementedError

    @abc.abstractmethod
    def save(self, state: dict) -> None:
        """Atomically persist the updated lock state."""
        raise NotImplementedError


class FileLockStore(LockStore):
    """Local filesystem LockStore using flock sidecar mutex + atomic fsync/os.replace."""

    def __init__(self, lock_path: Path):
        self.lock_path = Path(lock_path)
        self.mutex_path = self.lock_path.with_name(self.lock_path.name + ".flock")

    @contextlib.contextmanager
    def transaction(self) -> Iterator[None]:
        if self.lock_path.is_symlink() or self.mutex_path.is_symlink():
            raise ValueError("锁路径不能为符号链接")
        self.lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.mutex_path, flags, 0o600)
        try:
            os.chmod(self.mutex_path, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def load(self) -> dict | None:
        if self.lock_path.is_symlink():
            raise ValueError(f"锁状态文件不能为符号链接: {self.lock_path}")
        if not self.lock_path.exists():
            return None
        raw = self.lock_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("锁状态文件格式无效")
        return data

    def save(self, state: dict) -> None:
        _atomic_write_json(self.lock_path, state, mode=0o600)


class FailoverLockManager:
    """Single-master lease manager with strictly monotonic fencing tokens and TTL expiration."""

    def __init__(self, store: LockStore, *, clock: Callable[[], float] | None = None):
        self.store = store
        self._clock = clock or time.time

    def _now(self) -> float:
        return _validate_finite_float(self._clock(), "clock", positive=True)

    @staticmethod
    def _validate_nonempty(value: str, label: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{label} 不能为空")
        return value.strip()

    @staticmethod
    def _validate_token(fencing_token: object) -> int:
        if type(fencing_token) is not int or fencing_token < 1:
            raise ValueError("fencing_token 必须为正整数")
        return fencing_token

    @staticmethod
    def _validate_ttl(ttl_sec: object) -> float:
        return _validate_finite_float(ttl_sec, "ttl_sec", positive=True)

    @staticmethod
    def _append_history(state: dict, event: dict) -> list[dict]:
        history = list(state.get("history_tail") or [])
        history.append(event)
        return history[-HISTORY_LIMIT:]

    def inspect(self) -> dict:
        with self.store.transaction():
            state = self.store.load()
        now = self._now()
        if state is None:
            return {
                "initialized": False,
                "active": False,
                "expired": False,
                "fencing_token": 0,
                "holder_id": None,
                "target_host": None,
                "acquired_at": None,
                "renewed_at": None,
                "expires_at": None,
                "remaining_sec": 0.0,
                "release_reason": None,
                "inspected_at": now,
            }
        active = bool(state.get("active"))
        expires_at = state.get("expires_at")
        expired = bool(active and isinstance(expires_at, (int, float)) and now >= float(expires_at))
        effective_active = bool(active and not expired)
        remaining = max(0.0, float(expires_at) - now) if effective_active and isinstance(expires_at, (int, float)) else 0.0
        return {
            "initialized": True,
            "active": effective_active,
            "raw_active": active,
            "expired": expired,
            "fencing_token": int(state.get("fencing_token") or 0),
            "holder_id": state.get("holder_id"),
            "target_host": state.get("target_host"),
            "acquired_at": state.get("acquired_at"),
            "renewed_at": state.get("renewed_at"),
            "expires_at": expires_at,
            "remaining_sec": round(remaining, 3),
            "released_at": state.get("released_at"),
            "release_reason": state.get("release_reason"),
            "inspected_at": now,
        }

    def acquire(self, holder_id: str, target_host: str, ttl_sec: float = DEFAULT_TTL_SEC) -> dict:
        holder_id = self._validate_nonempty(holder_id, "holder_id")
        target_host = self._validate_nonempty(target_host, "target_host")
        ttl = self._validate_ttl(ttl_sec)

        with self.store.transaction():
            now = self._now()
            current = self.store.load()
            prev_token = int(current.get("fencing_token") or 0) if current else 0
            took_over_expired = False

            if current and current.get("active"):
                expires_at = float(current.get("expires_at") or 0.0)
                if now < expires_at:
                    return {
                        "acquired": False,
                        "conflict": True,
                        "reason": "lease_active",
                        "current_holder": current.get("holder_id"),
                        "current_target_host": current.get("target_host"),
                        "current_token": prev_token,
                        "expires_at": expires_at,
                        "remaining_sec": round(expires_at - now, 3),
                    }
                took_over_expired = True

            new_token = prev_token + 1
            history_source = current or {}
            history = self._append_history(
                history_source,
                {
                    "event": "acquire_after_expiry" if took_over_expired else "acquire",
                    "at": now,
                    "holder_id": holder_id,
                    "target_host": target_host,
                    "fencing_token": new_token,
                    **({"replaced_holder": current.get("holder_id"), "replaced_token": prev_token}
                       if took_over_expired and current else {}),
                },
            )
            new_state = {
                "schema": 1,
                "fencing_token": new_token,
                "active": True,
                "holder_id": holder_id,
                "target_host": target_host,
                "acquired_at": now,
                "renewed_at": now,
                "expires_at": now + ttl,
                "released_at": None,
                "release_reason": None,
                "history_tail": history,
            }
            self.store.save(new_state)

        return {
            "acquired": True,
            "conflict": False,
            "took_over_expired": took_over_expired,
            "fencing_token": new_token,
            "holder_id": holder_id,
            "target_host": target_host,
            "acquired_at": now,
            "expires_at": now + ttl,
            "ttl_sec": ttl,
        }

    def renew(self, holder_id: str, fencing_token: int, ttl_sec: float = DEFAULT_TTL_SEC) -> dict:
        holder_id = self._validate_nonempty(holder_id, "holder_id")
        token = self._validate_token(fencing_token)
        ttl = self._validate_ttl(ttl_sec)

        with self.store.transaction():
            now = self._now()
            current = self.store.load()
            if not current or not current.get("active"):
                return {"renewed": False, "reason": "lock_not_active"}
            if int(current.get("fencing_token") or 0) != token:
                return {
                    "renewed": False,
                    "reason": "fencing_token_mismatch",
                    "current_token": int(current.get("fencing_token") or 0),
                }
            if current.get("holder_id") != holder_id:
                return {
                    "renewed": False,
                    "reason": "holder_mismatch",
                    "current_holder": current.get("holder_id"),
                }
            if now >= float(current.get("expires_at") or 0.0):
                return {"renewed": False, "reason": "lease_expired"}

            updated = dict(current)
            updated["renewed_at"] = now
            updated["expires_at"] = now + ttl
            updated["history_tail"] = self._append_history(
                current,
                {"event": "renew", "at": now, "holder_id": holder_id, "fencing_token": token, "expires_at": now + ttl},
            )
            self.store.save(updated)

        return {
            "renewed": True,
            "fencing_token": token,
            "holder_id": holder_id,
            "target_host": updated.get("target_host"),
            "renewed_at": now,
            "expires_at": now + ttl,
        }

    def verify_fencing(
        self,
        holder_id: str,
        fencing_token: int,
        *,
        expected_target_host: str | None = None,
    ) -> dict:
        holder_id = self._validate_nonempty(holder_id, "holder_id")
        token = self._validate_token(fencing_token)
        with self.store.transaction():
            now = self._now()
            current = self.store.load()
        if not current or not current.get("active"):
            return {"valid": False, "reason": "lock_not_active"}
        if int(current.get("fencing_token") or 0) != token:
            return {
                "valid": False,
                "reason": "fencing_token_mismatch",
                "current_token": int(current.get("fencing_token") or 0),
            }
        if current.get("holder_id") != holder_id:
            return {
                "valid": False,
                "reason": "holder_mismatch",
                "current_holder": current.get("holder_id"),
            }
        expires_at = float(current.get("expires_at") or 0.0)
        if now >= expires_at:
            return {"valid": False, "reason": "lease_expired", "expires_at": expires_at}
        if expected_target_host is not None:
            if not isinstance(expected_target_host, str) or not expected_target_host.strip():
                raise ValueError("expected_target_host 不能为空")
            clean_expected = expected_target_host.strip()
            if current.get("target_host") != clean_expected:
                return {
                    "valid": False,
                    "reason": "target_host_mismatch",
                    "locked_target_host": current.get("target_host"),
                    "expected_target_host": clean_expected,
                }
        return {
            "valid": True,
            "reason": "ok",
            "holder_id": holder_id,
            "fencing_token": token,
            "target_host": current.get("target_host"),
            "expires_at": expires_at,
            "remaining_sec": round(expires_at - now, 3),
        }

    def release(self, holder_id: str, fencing_token: int, reason: str = "completed") -> dict:
        holder_id = self._validate_nonempty(holder_id, "holder_id")
        token = self._validate_token(fencing_token)
        clean_reason = self._validate_nonempty(reason, "reason")

        with self.store.transaction():
            now = self._now()
            current = self.store.load()
            if not current or not current.get("active"):
                return {"released": False, "reason": "lock_not_active"}
            if int(current.get("fencing_token") or 0) != token:
                return {
                    "released": False,
                    "reason": "fencing_token_mismatch",
                    "current_token": int(current.get("fencing_token") or 0),
                }
            if current.get("holder_id") != holder_id:
                return {
                    "released": False,
                    "reason": "holder_mismatch",
                    "current_holder": current.get("holder_id"),
                }

            updated = dict(current)
            updated["active"] = False
            updated["released_at"] = now
            updated["release_reason"] = clean_reason
            updated["history_tail"] = self._append_history(
                current,
                {
                    "event": "release",
                    "at": now,
                    "holder_id": holder_id,
                    "fencing_token": token,
                    "reason": clean_reason,
                },
            )
            self.store.save(updated)

        return {
            "released": True,
            "fencing_token": token,
            "holder_id": holder_id,
            "released_at": now,
            "release_reason": clean_reason,
        }


def evaluate_failover_gates(
    *,
    quorum_result: dict,
    lock_manager: FailoverLockManager,
    holder_id: str,
    fencing_token: int,
    target_host: str,
    target_healthy: bool,
    backup_age_sec: float | None,
    max_backup_age_sec: float = DEFAULT_MAX_BACKUP_AGE_SEC,
    split_brain_detected: bool = False,
    old_primary_still_serving: bool = False,
    authoritative_dns_ips: Sequence[str] | None = None,
    expected_source_ip: str | None = None,
) -> dict:
    """Evaluate all fail-closed safety gates before authorizing automated cutover."""
    max_backup_age_sec = _validate_finite_float(max_backup_age_sec, "max_backup_age_sec", positive=True)

    blocking_reasons: list[str] = []

    # Gate 1: Multi-observer quorum
    quorum_ok = bool(isinstance(quorum_result, dict) and quorum_result.get("quorum_reached") is True)
    if not quorum_ok:
        q_reasons = (quorum_result or {}).get("reasons") or ["quorum_not_reached"]
        for item in q_reasons:
            blocking_reasons.append(f"quorum:{item}")

    # Gate 2: Single-master lease + fencing token (empty target_host strictly rejected)
    clean_target_host = target_host.strip() if isinstance(target_host, str) else ""
    if not clean_target_host:
        lock_check = {"valid": False, "reason": "target_host_empty"}
    else:
        try:
            lock_check = lock_manager.verify_fencing(holder_id, fencing_token, expected_target_host=clean_target_host)
        except ValueError as exc:
            lock_check = {"valid": False, "reason": str(exc)}
    lock_ok = bool(lock_check.get("valid") is True)
    if not lock_ok:
        blocking_reasons.append(f"lock:{lock_check.get('reason', 'invalid')}")

    # Gate 3: Target readiness
    target_ok = target_healthy is True
    if not target_ok:
        blocking_reasons.append("target_unhealthy")

    # Gate 4: Backup freshness (RPO gate with strict finiteness)
    backup_is_num = (not isinstance(backup_age_sec, bool)) and isinstance(backup_age_sec, (int, float))
    backup_finite = backup_is_num and math.isfinite(float(backup_age_sec))
    backup_ok = backup_finite and 0.0 <= float(backup_age_sec) <= max_backup_age_sec
    if not backup_ok:
        if backup_age_sec is None:
            blocking_reasons.append("backup_age_unknown")
        elif not backup_finite:
            blocking_reasons.append("backup_age_not_finite")
        elif float(backup_age_sec) < 0:
            blocking_reasons.append("backup_age_negative")
        else:
            blocking_reasons.append("backup_too_old")

    # Gate 5: Split-brain / dual-primary checks (fail-closed even when expected_source_ip is None)
    split_brain_reasons: list[str] = []
    if split_brain_detected:
        split_brain_reasons.append("split_brain_signal_detected")
    if old_primary_still_serving:
        split_brain_reasons.append("old_primary_still_serving")
    clean_source_ip = expected_source_ip.strip() if isinstance(expected_source_ip, str) and expected_source_ip.strip() else None
    if authoritative_dns_ips is not None:
        dns_set = {str(ip).strip() for ip in authoritative_dns_ips if str(ip).strip()}
        if not dns_set:
            split_brain_reasons.append("authoritative_dns_empty")
        elif len(dns_set) > 1:
            if clean_source_ip and clean_target_host and {clean_source_ip, clean_target_host} <= dns_set:
                split_brain_reasons.append("authoritative_dns_dual_primary")
            else:
                split_brain_reasons.append("authoritative_dns_multiple_ips")
        elif clean_target_host and clean_target_host in dns_set:
            split_brain_reasons.append("authoritative_dns_already_switched")
        elif clean_source_ip is None:
            split_brain_reasons.append("authoritative_dns_source_unverified")
        elif dns_set != {clean_source_ip}:
            split_brain_reasons.append("authoritative_dns_unexpected_ip")
    elif clean_source_ip is not None:
        split_brain_reasons.append("authoritative_dns_missing")
    split_brain_ok = len(split_brain_reasons) == 0
    for item in split_brain_reasons:
        blocking_reasons.append(f"split_brain:{item}")

    approved = not blocking_reasons
    return {
        "approved": approved,
        "action": "proceed_failover" if approved else "hold_for_manual_confirmation",
        "blocking_reasons": blocking_reasons,
        "gates": {
            "quorum": {"ok": quorum_ok, "detail": quorum_result},
            "lock": {"ok": lock_ok, "detail": lock_check},
            "target_healthy": {"ok": target_ok},
            "backup_freshness": {
                "ok": backup_ok,
                "backup_age_sec": backup_age_sec,
                "max_backup_age_sec": max_backup_age_sec,
            },
            "no_split_brain": {"ok": split_brain_ok, "reasons": split_brain_reasons},
        },
    }


def _load_observations(path: Path) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("observations"), list):
        return data["observations"]
    raise ValueError("观测输入 JSON 必须是观测数组或包含 observations 键的对象")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="独立监控多点仲裁与单主接管锁管理工具")
    parser.add_argument("--lock-file", type=Path, required=True, help="单主接管锁状态 JSON 路径")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("inspect", help="只读查看当前单主接管锁状态")

    p_acq = sub.add_parser("acquire", help="获取单主接管租约锁")
    p_acq.add_argument("--holder-id", required=True)
    p_acq.add_argument("--target-host", required=True)
    p_acq.add_argument("--ttl-sec", type=float, default=DEFAULT_TTL_SEC)

    p_ren = sub.add_parser("renew", help="续租已持有的单主接管锁")
    p_ren.add_argument("--holder-id", required=True)
    p_ren.add_argument("--fencing-token", type=int, required=True)
    p_ren.add_argument("--ttl-sec", type=float, default=DEFAULT_TTL_SEC)

    p_ver = sub.add_parser("verify", help="校验 holder 与 fencing token 是否仍有效")
    p_ver.add_argument("--holder-id", required=True)
    p_ver.add_argument("--fencing-token", type=int, required=True)
    p_ver.add_argument("--target-host", default=None)

    p_rel = sub.add_parser("release", help="释放已持有的单主接管锁")
    p_rel.add_argument("--holder-id", required=True)
    p_rel.add_argument("--fencing-token", type=int, required=True)
    p_rel.add_argument("--reason", default="completed")

    p_eval = sub.add_parser("evaluate", help="联合评估多点仲裁、单主锁、归档年龄与防脑裂门禁")
    p_eval.add_argument("--observations-file", type=Path, required=True)
    p_eval.add_argument("--holder-id", required=True)
    p_eval.add_argument("--fencing-token", type=int, required=True)
    p_eval.add_argument("--target-host", required=True)
    p_eval.add_argument("--target-healthy", action="store_true")
    p_eval.add_argument("--backup-age-sec", type=float, default=None)
    p_eval.add_argument("--max-backup-age-sec", type=float, default=DEFAULT_MAX_BACKUP_AGE_SEC)
    p_eval.add_argument("--max-observation-age-sec", type=float, default=DEFAULT_MAX_OBSERVATION_AGE_SEC)
    p_eval.add_argument("--min-quorum", type=int, default=DEFAULT_MIN_QUORUM)
    p_eval.add_argument("--min-ratio", type=float, default=DEFAULT_MIN_RATIO)
    p_eval.add_argument("--split-brain-detected", action="store_true")
    p_eval.add_argument("--old-primary-still-serving", action="store_true")
    p_eval.add_argument("--expected-source-ip", default=None)
    p_eval.add_argument("--authoritative-dns-ip", action="append", default=None)

    args = parser.parse_args(argv)
    manager = FailoverLockManager(FileLockStore(args.lock_file))

    try:
        if args.cmd == "inspect":
            result = manager.inspect()
            code = 0
        elif args.cmd == "acquire":
            result = manager.acquire(args.holder_id, args.target_host, args.ttl_sec)
            code = 0 if result["acquired"] else 2
        elif args.cmd == "renew":
            result = manager.renew(args.holder_id, args.fencing_token, args.ttl_sec)
            code = 0 if result["renewed"] else 2
        elif args.cmd == "verify":
            result = manager.verify_fencing(args.holder_id, args.fencing_token, expected_target_host=args.target_host)
            code = 0 if result["valid"] else 2
        elif args.cmd == "release":
            result = manager.release(args.holder_id, args.fencing_token, args.reason)
            code = 0 if result["released"] else 2
        elif args.cmd == "evaluate":
            obs = _load_observations(args.observations_file)
            quorum = evaluate_quorum(
                obs,
                max_observation_age_sec=args.max_observation_age_sec,
                min_quorum=args.min_quorum,
                min_ratio=args.min_ratio,
            )
            result = evaluate_failover_gates(
                quorum_result=quorum,
                lock_manager=manager,
                holder_id=args.holder_id,
                fencing_token=args.fencing_token,
                target_host=args.target_host,
                target_healthy=args.target_healthy,
                backup_age_sec=args.backup_age_sec,
                max_backup_age_sec=args.max_backup_age_sec,
                split_brain_detected=args.split_brain_detected,
                old_primary_still_serving=args.old_primary_still_serving,
                authoritative_dns_ips=args.authoritative_dns_ip,
                expected_source_ip=args.expected_source_ip,
            )
            code = 0 if result["approved"] else 2
        else:
            raise ValueError(f"未知子命令: {args.cmd}")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
