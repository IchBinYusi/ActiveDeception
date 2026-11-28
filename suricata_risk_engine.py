#!/usr/bin/env python3

"""Suricata EVE 기반 OWASP Top 10:2025 위험 점수 엔진.

주요 설계 목표:
- 요청/응답 방향에 맞는 실제 행위자 IP 귀속
- 서버 보안 설정 경고와 공격자 행위 점수 분리
- 로그 오프셋과 상태 저장 사이의 장애 복구 가능성
- 동일 이벤트 중복 및 짧은 시간 반복 경고 억제
- 시간 경과에 따른 위험 점수 감쇠
- 기존 risky_ips.json 소비자와의 호환성 유지
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, TextIO


SCHEMA_VERSION = 2

DEFAULT_EVE_LOG = Path("/var/log/suricata/eve.json")
DEFAULT_BASE_DIR = Path("/opt/deception-controller")

OWASP_SID_MIN = 9901001
OWASP_SID_MAX = 9901066

DEFAULT_TRUSTED_NETWORKS = (
    "127.0.0.0/8",
    "::1/128",
)

CATEGORY_SCORES = {
    "A01": 7,
    "A02": 3,
    "A03": 5,
    "A04": 4,
    "A05": 9,
    "A06": 6,
    "A07": 7,
    "A08": 9,
    "A09": 4,
    "A10": 6,
}

CONFIDENCE_MULTIPLIERS = {
    "high": 1.0,
    "medium": 0.7,
    "low": 0.4,
}

SID_SCORE_OVERRIDES = {
    9901001: 8,
    9901002: 9,
    9901006: 9,
    9901007: 9,
    9901008: 8,
    9901009: 5,
    9901010: 5,
    9901012: 3,
    9901020: 5,
    9901021: 5,
    9901022: 5,
    9901028: 10,
    9901029: 10,
    9901030: 8,
    9901031: 8,
    9901032: 10,
    9901033: 10,
    9901034: 10,
    9901035: 10,
    9901036: 10,
    9901037: 9,
    9901039: 8,
    9901040: 10,
    9901042: 10,
    9901043: 8,
    9901046: 6,
    9901048: 9,
    9901049: 10,
    9901050: 9,
    9901051: 10,
    9901052: 10,
    9901053: 10,
    9901054: 9,
    9901056: 7,
    9901057: 7,
    9901058: 5,
    9901060: 9,
    9901061: 9,
    9901062: 7,
    9901063: 5,
    9901064: 6,
}

# 응답 패킷에서 공격 주체가 dest_ip인 규칙입니다.
DESTINATION_ACTOR_SIDS = {
    9901013, 9901014, 9901015,
    9901023, 9901024, 9901025, 9901026, 9901027,
    9901047,
    9901065,
}

# 공격자 행위가 아니라 서버 보안 상태/정책 문제에 가까운 규칙입니다.
# 기본값에서는 위험 IP 점수에 포함하지 않고 state["posture"]에 별도 집계합니다.
POSTURE_ONLY_SIDS = {
    9901013, 9901014, 9901015,
    9901020, 9901021, 9901022, 9901023,
    9901024, 9901025, 9901026, 9901027,
}


@dataclass(frozen=True)
class EngineConfig:
    eve_log: Path
    base_dir: Path
    trusted_networks: tuple[Any, ...]
    watch_threshold: float = 8.0
    risk_threshold: float = 15.0
    critical_threshold: float = 30.0
    max_score_per_ip: float = 100.0
    score_half_life_hours: float = 12.0
    repeat_window_seconds: int = 60
    repeat_multiplier: float = 0.25
    dedup_ttl_hours: int = 72
    max_dedup_entries: int = 20_000
    stale_ip_days: int = 7
    evidence_limit: int = 20
    use_xff: bool = False
    score_posture_events: bool = False

    @property
    def state_file(self) -> Path:
        return self.base_dir / "risk_state.json"

    @property
    def risky_ips_file(self) -> Path:
        return self.base_dir / "risky_ips.json"

    @property
    def offset_file(self) -> Path:
        return self.base_dir / "eve_offset.json"

    @property
    def lock_file(self) -> Path:
        return self.base_dir / "risk_engine.lock"


@dataclass
class RunStats:
    read_lines: int = 0
    scored_alerts: int = 0
    posture_alerts: int = 0
    duplicate_alerts: int = 0
    ignored_alerts: int = 0
    malformed_lines: int = 0
    partial_lines: int = 0


def utc_now_dt() -> datetime:
    return datetime.now(timezone.utc)


def isoformat_utc(value: datetime | None = None) -> str:
    current = value or utc_now_dt()
    return current.astimezone(timezone.utc).isoformat()


def parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError) as error:
        print(f"[WARNING] JSON 읽기 실패: {path}: {error}", file=sys.stderr)
        return default


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        dir=str(path.parent),
        text=True,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(data, file, ensure_ascii=False, indent=2, sort_keys=True)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary_name, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


@contextmanager
def exclusive_lock(path: Path) -> Iterator[TextIO]:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+", encoding="utf-8") as lock_file:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError("다른 위험 점수 계산기가 실행 중입니다.") from error
        try:
            lock_file.seek(0)
            lock_file.truncate()
            lock_file.write(f"pid={os.getpid()} started_at={isoformat_utc()}\n")
            lock_file.flush()
            yield lock_file
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def get_owasp_category(sid: int) -> str | None:
    ranges = (
        (9901001, 9901008, "A01"),
        (9901009, 9901015, "A02"),
        (9901016, 9901019, "A03"),
        (9901020, 9901027, "A04"),
        (9901028, 9901041, "A05"),
        (9901042, 9901045, "A06"),
        (9901046, 9901049, "A07"),
        (9901050, 9901055, "A08"),
        (9901056, 9901059, "A09"),
        (9901060, 9901066, "A10"),
    )
    for minimum, maximum, category in ranges:
        if minimum <= sid <= maximum:
            return category
    return None


def parse_metadata(metadata: Any) -> dict[str, str]:
    parsed: dict[str, str] = {}
    if isinstance(metadata, dict):
        for key, value in metadata.items():
            if isinstance(value, list):
                normalized = str(value[0]).strip() if value else ""
            else:
                normalized = str(value).strip()
            parsed[str(key).lower()] = normalized
        return parsed
    if isinstance(metadata, str):
        entries = [metadata]
    elif isinstance(metadata, list):
        entries = [str(item) for item in metadata]
    else:
        return parsed
    for entry in entries:
        for section in entry.split(","):
            parts = section.strip().split(None, 1)
            if len(parts) == 2:
                parsed[parts[0].lower()] = parts[1].strip()
    return parsed


def calculate_event_score(
    sid: int,
    category: str,
    metadata: dict[str, str],
) -> tuple[float, str]:
    confidence = metadata.get("confidence", "medium").lower()
    if confidence not in CONFIDENCE_MULTIPLIERS:
        confidence = "medium"
    base_score = SID_SCORE_OVERRIDES.get(
        sid,
        CATEGORY_SCORES.get(category, 3),
    )
    return round(base_score * CONFIDENCE_MULTIPLIERS[confidence], 2), confidence


def default_state(config: EngineConfig) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "updated_at": isoformat_utc(),
        "thresholds": {
            "watch": config.watch_threshold,
            "risky": config.risk_threshold,
            "critical": config.critical_threshold,
        },
        "ips": {},
        "posture": {
            "event_count": 0,
            "last_seen": None,
            "findings": {},
        },
        "recent_event_ids": {},
    }


def normalize_state(state: Any, config: EngineConfig) -> dict[str, Any]:
    if not isinstance(state, dict):
        return default_state(config)
    state.setdefault("schema_version", SCHEMA_VERSION)
    state.setdefault("ips", {})
    state.setdefault("recent_event_ids", {})
    state.setdefault(
        "posture",
        {"event_count": 0, "last_seen": None, "findings": {}},
    )
    state["thresholds"] = {
        "watch": config.watch_threshold,
        "risky": config.risk_threshold,
        "critical": config.critical_threshold,
    }
    return state


def risk_level(score: float, config: EngineConfig) -> str:
    if score >= config.critical_threshold:
        return "CRITICAL"
    if score >= config.risk_threshold:
        return "HIGH"
    if score >= config.watch_threshold:
        return "WATCH"
    return "NORMAL"


def refresh_record_status(record: dict[str, Any], config: EngineConfig) -> None:
    score = float(record.get("score", 0.0))
    level = risk_level(score, config)
    record["risk_level"] = level
    # 기존 Nginx Controller 호환성을 위해 status 값은 NORMAL/RISKY만 유지합니다.
    record["status"] = "RISKY" if score >= config.risk_threshold else "NORMAL"


def ensure_ip_record(
    state: dict[str, Any],
    actor_ip: str,
    now: datetime,
) -> dict[str, Any]:
    ips = state.setdefault("ips", {})
    if actor_ip not in ips:
        ips[actor_ip] = {
            "score": 0.0,
            "status": "NORMAL",
            "risk_level": "NORMAL",
            "event_count": 0,
            "scored_event_count": 0,
            "repeat_event_count": 0,
            "first_seen": None,
            "last_seen": None,
            "score_updated_at": isoformat_utc(now),
            "categories": {},
            "signatures": {},
            "recent_score_keys": {},
            "recent_events": [],
        }
    return ips[actor_ip]


def apply_score_decay(
    state: dict[str, Any],
    config: EngineConfig,
    now: datetime,
) -> None:
    if config.score_half_life_hours <= 0:
        return
    stale_before = now - timedelta(days=config.stale_ip_days)
    remove_ips: list[str] = []

    for actor_ip, record in state.get("ips", {}).items():
        previous = parse_datetime(
            record.get("score_updated_at") or record.get("last_seen")
        )
        if previous is None:
            previous = now
        elapsed = max(0.0, (now - previous).total_seconds())
        factor = 0.5 ** (elapsed / (config.score_half_life_hours * 3600.0))
        decayed = float(record.get("score", 0.0)) * factor
        record["score"] = 0.0 if decayed < 0.01 else round(decayed, 2)
        record["score_updated_at"] = isoformat_utc(now)

        for category_record in record.get("categories", {}).values():
            category_score = float(category_record.get("score", 0.0)) * factor
            category_record["score"] = round(category_score, 2)

        refresh_record_status(record, config)
        last_seen = parse_datetime(record.get("last_seen"))
        if record["score"] == 0.0 and last_seen and last_seen < stale_before:
            remove_ips.append(actor_ip)

    for actor_ip in remove_ips:
        del state["ips"][actor_ip]


def prune_runtime_state(
    state: dict[str, Any],
    config: EngineConfig,
    now: datetime,
) -> None:
    cutoff_epoch = (now - timedelta(hours=config.dedup_ttl_hours)).timestamp()
    recent = state.setdefault("recent_event_ids", {})
    valid: list[tuple[str, float]] = []
    for event_id, stored_at in recent.items():
        try:
            epoch = float(stored_at)
        except (TypeError, ValueError):
            continue
        if epoch >= cutoff_epoch:
            valid.append((event_id, epoch))
    valid.sort(key=lambda item: item[1], reverse=True)
    state["recent_event_ids"] = dict(valid[: config.max_dedup_entries])

    score_key_cutoff = now - timedelta(hours=24)
    for record in state.get("ips", {}).values():
        score_keys = record.setdefault("recent_score_keys", {})
        record["recent_score_keys"] = {
            key: timestamp
            for key, timestamp in score_keys.items()
            if (parse_datetime(timestamp) or datetime.min.replace(tzinfo=timezone.utc))
            >= score_key_cutoff
        }


def valid_ip(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.split(",", 1)[0].strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def is_trusted(ip: str, config: EngineConfig) -> bool:
    address = ipaddress.ip_address(ip)
    return any(address in network for network in config.trusted_networks)


def resolve_actor_ip(
    event: dict[str, Any],
    sid: int,
    config: EngineConfig,
) -> str | None:
    if config.use_xff:
        xff = valid_ip(event.get("xff"))
        if xff:
            return xff
    field = "dest_ip" if sid in DESTINATION_ACTOR_SIDS else "src_ip"
    return valid_ip(event.get(field))


def event_fingerprint(event: dict[str, Any], sid: int) -> str:
    fields = (
        event.get("timestamp"),
        event.get("flow_id"),
        event.get("tx_id"),
        sid,
        event.get("src_ip"),
        event.get("src_port"),
        event.get("dest_ip"),
        event.get("dest_port"),
    )
    payload = "|".join("" if value is None else str(value) for value in fields)
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


def record_posture_event(
    state: dict[str, Any],
    sid: int,
    category: str,
    signature: str,
    timestamp: str,
    event: dict[str, Any],
) -> None:
    posture = state.setdefault(
        "posture",
        {"event_count": 0, "last_seen": None, "findings": {}},
    )
    posture["event_count"] = int(posture.get("event_count", 0)) + 1
    posture["last_seen"] = timestamp
    finding = posture.setdefault("findings", {}).setdefault(
        str(sid),
        {
            "signature": signature,
            "category": category,
            "count": 0,
            "first_seen": timestamp,
            "last_seen": timestamp,
            "last_source": None,
            "last_destination": None,
        },
    )
    finding["count"] += 1
    finding["last_seen"] = timestamp
    finding["last_source"] = event.get("src_ip")
    finding["last_destination"] = event.get("dest_ip")


def process_alert(
    event: dict[str, Any],
    state: dict[str, Any],
    config: EngineConfig,
    now: datetime,
) -> str:
    if event.get("event_type") != "alert":
        return "ignored"
    alert = event.get("alert")
    if not isinstance(alert, dict):
        return "ignored"
    try:
        sid = int(alert.get("signature_id"))
    except (TypeError, ValueError):
        return "ignored"
    if not OWASP_SID_MIN <= sid <= OWASP_SID_MAX:
        return "ignored"
    category = get_owasp_category(sid)
    if category is None:
        return "ignored"

    fingerprint = event_fingerprint(event, sid)
    recent_ids = state.setdefault("recent_event_ids", {})
    if fingerprint in recent_ids:
        return "duplicate"

    event_time = parse_datetime(event.get("timestamp")) or now
    timestamp = isoformat_utc(event_time)
    signature = str(alert.get("signature") or f"SID {sid}")
    recent_ids[fingerprint] = now.timestamp()

    if sid in POSTURE_ONLY_SIDS and not config.score_posture_events:
        record_posture_event(
            state, sid, category, signature, timestamp, event
        )
        return "posture"

    actor_ip = resolve_actor_ip(event, sid, config)
    if actor_ip is None or is_trusted(actor_ip, config):
        return "ignored"

    metadata = parse_metadata(alert.get("metadata"))
    base_score, confidence = calculate_event_score(sid, category, metadata)
    destination_ip = valid_ip(event.get("dest_ip"))
    record = ensure_ip_record(state, actor_ip, now)

    repeat_key = f"{sid}@{destination_ip or '-'}"
    score_keys = record.setdefault("recent_score_keys", {})
    previous_event = parse_datetime(score_keys.get(repeat_key))
    is_repeat = False
    if previous_event is not None:
        elapsed = (event_time - previous_event).total_seconds()
        is_repeat = 0 <= elapsed <= config.repeat_window_seconds
    score_keys[repeat_key] = timestamp

    awarded_score = base_score
    if is_repeat:
        awarded_score = max(0.25, round(base_score * config.repeat_multiplier, 2))

    old_score = float(record.get("score", 0.0))
    new_score = min(config.max_score_per_ip, old_score + awarded_score)
    actual_award = round(new_score - old_score, 2)
    record["score"] = round(new_score, 2)
    record["score_updated_at"] = isoformat_utc(now)
    record["event_count"] = int(record.get("event_count", 0)) + 1
    record["scored_event_count"] = int(
        record.get("scored_event_count", 0)
    ) + (1 if actual_award > 0 else 0)
    if is_repeat:
        record["repeat_event_count"] = int(
            record.get("repeat_event_count", 0)
        ) + 1
    record["first_seen"] = record.get("first_seen") or timestamp
    record["last_seen"] = timestamp

    category_record = record.setdefault("categories", {}).setdefault(
        category,
        {"score": 0.0, "event_count": 0},
    )
    category_record["score"] = round(
        float(category_record.get("score", 0.0)) + actual_award,
        2,
    )
    category_record["event_count"] = int(
        category_record.get("event_count", 0)
    ) + 1

    signature_record = record.setdefault("signatures", {}).setdefault(
        str(sid),
        {
            "signature": signature,
            "category": category,
            "confidence": confidence,
            "base_score": base_score,
            "count": 0,
            "repeat_count": 0,
            "total_score_awarded": 0.0,
            "first_seen": timestamp,
            "last_seen": timestamp,
            "last_destination": None,
        },
    )
    signature_record["count"] += 1
    signature_record["repeat_count"] += 1 if is_repeat else 0
    signature_record["total_score_awarded"] = round(
        float(signature_record.get("total_score_awarded", 0.0))
        + actual_award,
        2,
    )
    signature_record["last_seen"] = timestamp
    signature_record["last_destination"] = destination_ip

    evidence = record.setdefault("recent_events", [])
    evidence.append(
        {
            "timestamp": timestamp,
            "sid": sid,
            "category": category,
            "signature": signature,
            "confidence": confidence,
            "score_awarded": actual_award,
            "repeat_discounted": is_repeat,
            "source": event.get("src_ip"),
            "destination": event.get("dest_ip"),
            "flow_id": event.get("flow_id"),
        }
    )
    if len(evidence) > config.evidence_limit:
        del evidence[: len(evidence) - config.evidence_limit]

    refresh_record_status(record, config)
    return "scored"


def build_risky_ips(
    state: dict[str, Any],
    config: EngineConfig,
) -> dict[str, Any]:
    risky_ips: dict[str, Any] = {}
    for ip, data in state.get("ips", {}).items():
        if data.get("status") != "RISKY":
            continue
        ranked_categories = sorted(
            data.get("categories", {}).items(),
            key=lambda item: float(item[1].get("score", 0.0)),
            reverse=True,
        )
        risky_ips[ip] = {
            "score": round(float(data.get("score", 0.0)), 2),
            "status": "RISKY",
            "risk_level": data.get("risk_level", "HIGH"),
            "event_count": data.get("event_count", 0),
            "first_seen": data.get("first_seen"),
            "last_seen": data.get("last_seen"),
            "categories": [name for name, _ in ranked_categories],
            "top_signatures": sorted(
                data.get("signatures", {}).keys(),
                key=lambda sid: float(
                    data["signatures"][sid].get("total_score_awarded", 0.0)
                ),
                reverse=True,
            )[:5],
        }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": isoformat_utc(),
        "threshold": config.risk_threshold,
        "risky_ips": risky_ips,
    }


def read_offset(config: EngineConfig) -> dict[str, int]:
    data = load_json(config.offset_file, {"inode": 0, "offset": 0})
    if not isinstance(data, dict):
        return {"inode": 0, "offset": 0}
    try:
        inode = int(data.get("inode", 0))
        offset = int(data.get("offset", 0))
    except (TypeError, ValueError):
        inode, offset = 0, 0
    return {"inode": inode, "offset": max(0, offset)}


def process_eve_log(
    state: dict[str, Any],
    config: EngineConfig,
    now: datetime,
    full_scan: bool = False,
) -> tuple[RunStats, dict[str, Any]]:
    if not config.eve_log.exists():
        raise FileNotFoundError(f"Suricata 로그가 없습니다: {config.eve_log}")
    saved = read_offset(config)
    stats = RunStats()
    with config.eve_log.open("rb") as file:
        stat = os.fstat(file.fileno())
        start_offset = 0 if full_scan else saved["offset"]
        if saved["inode"] != stat.st_ino or start_offset > stat.st_size:
            start_offset = 0
        file.seek(start_offset)
        while True:
            line_start = file.tell()
            line = file.readline()
            if not line:
                break
            # 기록 중인 마지막 JSON 줄은 다음 실행 때 다시 읽습니다.
            if not line.endswith(b"\n"):
                file.seek(line_start)
                stats.partial_lines += 1
                break
            stats.read_lines += 1
            if not line.strip():
                continue
            try:
                event = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                stats.malformed_lines += 1
                continue
            if not isinstance(event, dict):
                stats.malformed_lines += 1
                continue
            result = process_alert(event, state, config, now)
            if result == "scored":
                stats.scored_alerts += 1
            elif result == "posture":
                stats.posture_alerts += 1
            elif result == "duplicate":
                stats.duplicate_alerts += 1
            else:
                stats.ignored_alerts += 1
        new_offset = file.tell()

    checkpoint = {
        "inode": stat.st_ino,
        "offset": new_offset,
        "updated_at": isoformat_utc(now),
    }
    return stats, checkpoint


def reset_data(config: EngineConfig) -> None:
    for path in (config.state_file, config.risky_ips_file, config.offset_file):
        try:
            path.unlink()
            print(f"[RESET] 삭제: {path}")
        except FileNotFoundError:
            pass


def print_summary(state: dict[str, Any], stats: RunStats | None = None) -> None:
    if stats:
        print(f"[OK] 읽은 EVE 줄: {stats.read_lines}건")
        print(f"[OK] 점수 반영 경고: {stats.scored_alerts}건")
        print(f"[OK] 서버 상태 경고: {stats.posture_alerts}건")
        print(f"[OK] 중복 제외 경고: {stats.duplicate_alerts}건")
        print(f"[OK] 무시한 이벤트: {stats.ignored_alerts}건")
        print(f"[OK] 잘못된 JSON 줄: {stats.malformed_lines}건")
        print(f"[OK] 기록 중인 보류 줄: {stats.partial_lines}건")

    ips = state.get("ips", {})
    if not ips:
        print("[INFO] 처리된 공격자 위험 점수가 없습니다.")
        return
    print()
    print("IP 주소                  점수    등급      상태     이벤트")
    print("-" * 68)
    sorted_items = sorted(
        ips.items(),
        key=lambda item: float(item[1].get("score", 0.0)),
        reverse=True,
    )
    for ip, data in sorted_items:
        print(
            f"{ip:<24}"
            f"{float(data.get('score', 0.0)):>6.2f}  "
            f"{str(data.get('risk_level', 'NORMAL')):<9} "
            f"{str(data.get('status', 'NORMAL')):<8} "
            f"{int(data.get('event_count', 0)):>5}"
        )


def build_config(args: argparse.Namespace) -> EngineConfig:
    networks = list(DEFAULT_TRUSTED_NETWORKS)
    networks.extend(args.trusted_network or [])
    try:
        parsed_networks = tuple(
            ipaddress.ip_network(value, strict=False) for value in networks
        )
    except ValueError as error:
        raise ValueError(f"신뢰 네트워크 형식 오류: {error}") from error

    if not 0 < args.watch_threshold <= args.risk_threshold:
        raise ValueError("WATCH 임계치는 0보다 크고 RISKY 임계치 이하여야 합니다.")
    if args.critical_threshold < args.risk_threshold:
        raise ValueError("CRITICAL 임계치는 RISKY 임계치 이상이어야 합니다.")
    if not 0 <= args.repeat_multiplier <= 1:
        raise ValueError("반복 가중치는 0~1 사이여야 합니다.")

    return EngineConfig(
        eve_log=Path(args.eve_log),
        base_dir=Path(args.base_dir),
        trusted_networks=parsed_networks,
        watch_threshold=args.watch_threshold,
        risk_threshold=args.risk_threshold,
        critical_threshold=args.critical_threshold,
        max_score_per_ip=args.max_score,
        score_half_life_hours=args.half_life_hours,
        repeat_window_seconds=args.repeat_window,
        repeat_multiplier=args.repeat_multiplier,
        use_xff=args.use_xff,
        score_posture_events=args.score_posture_events,
    )


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="OWASP Top 10:2025 Suricata 위험 점수 엔진"
    )
    parser.add_argument("--eve-log", default=str(DEFAULT_EVE_LOG))
    parser.add_argument("--base-dir", default=str(DEFAULT_BASE_DIR))
    parser.add_argument("--full-scan", action="store_true", help="상태를 새로 구성하며 EVE 로그 전체를 처리합니다.")
    parser.add_argument("--reset", action="store_true", help="상태와 오프셋을 삭제합니다.")
    parser.add_argument("--show", action="store_true", help="현재 상태만 출력합니다.")
    parser.add_argument("--dry-run", action="store_true", help="파일을 저장하지 않고 결과만 계산합니다.")
    parser.add_argument("--trusted-network", action="append", help="점수에서 제외할 IP 또는 CIDR입니다. 여러 번 지정할 수 있습니다.")
    parser.add_argument("--use-xff", action="store_true", help="Suricata가 검증해 기록한 최상위 xff 필드를 우선 사용합니다.")
    parser.add_argument("--score-posture-events", action="store_true", help="서버 설정/암호화 상태 경고도 IP 점수에 포함합니다.")
    parser.add_argument("--watch-threshold", type=float, default=8.0)
    parser.add_argument("--risk-threshold", type=float, default=15.0)
    parser.add_argument("--critical-threshold", type=float, default=30.0)
    parser.add_argument("--max-score", type=float, default=100.0)
    parser.add_argument("--half-life-hours", type=float, default=12.0, help="점수가 절반으로 감소하는 시간입니다. 0이면 감쇠하지 않습니다.")
    parser.add_argument("--repeat-window", type=int, default=60)
    parser.add_argument("--repeat-multiplier", type=float, default=0.25)
    return parser


def main() -> int:
    parser = create_parser()
    args = parser.parse_args()
    try:
        config = build_config(args)
    except ValueError as error:
        parser.error(str(error))

    try:
        config.base_dir.mkdir(parents=True, exist_ok=True)
        with exclusive_lock(config.lock_file):
            if args.reset:
                reset_data(config)
                return 0

            if args.show:
                state = normalize_state(
                    load_json(config.state_file, default_state(config)),
                    config,
                )
                print_summary(state)
                return 0

            now = utc_now_dt()
            if args.full_scan:
                state = default_state(config)
            else:
                state = normalize_state(
                    load_json(config.state_file, default_state(config)),
                    config,
                )

            apply_score_decay(state, config, now)
            prune_runtime_state(state, config, now)
            stats, checkpoint = process_eve_log(
                state=state,
                config=config,
                now=now,
                full_scan=args.full_scan,
            )
            prune_runtime_state(state, config, now)
            state["schema_version"] = SCHEMA_VERSION
            state["updated_at"] = isoformat_utc(now)

            if not args.dry_run:
                # 상태를 먼저 저장하고 오프셋을 마지막에 저장합니다. 중간 장애로
                # 같은 로그가 재처리되어도 recent_event_ids가 중복 점수를 막습니다.
                atomic_write_json(config.state_file, state)
                atomic_write_json(
                    config.risky_ips_file,
                    build_risky_ips(state, config),
                )
                atomic_write_json(config.offset_file, checkpoint)

            print_summary(state, stats)
            if args.dry_run:
                print("[DRY-RUN] 상태 파일과 오프셋을 변경하지 않았습니다.")
            else:
                print(f"[OK] 전체 상태: {config.state_file}")
                print(f"[OK] 위험 IP 목록: {config.risky_ips_file}")
            return 0
    except RuntimeError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 2
    except FileNotFoundError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    except PermissionError as error:
        print(f"[ERROR] 권한 오류: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"[ERROR] 처리 실패: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
