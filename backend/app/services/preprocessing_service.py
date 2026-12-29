"""Record-level preprocessing: field aliasing, validation, timestamp normalization,
event-type canonicalization and rule-based severity classification.

Pure functions, no database access. Every transformation applied to a record
is listed in ``NormalizedRecord.transformations`` for provenance.
"""
from __future__ import annotations

import hashlib
import re
from functools import lru_cache
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from app.engine.entities import normalize_device, normalize_ip, normalize_path, normalize_user

FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "event_uid": ("event_uid", "event_id", "eventid", "uid", "id", "record_id"),
    "timestamp": ("timestamp", "@timestamp", "time", "event_time", "datetime", "ts", "date"),
    "event_type": ("event_type", "eventtype", "type", "category", "event_name", "action_type"),
    "source": ("source", "log_source", "sourcetype", "data_source", "provider"),
    "source_host": ("source_host", "collector", "reporting_host"),
    "severity": ("severity", "level", "priority"),
    "user": ("user", "user_name", "username", "account", "src_user", "principal"),
    "src_ip": ("src_ip", "source_ip", "client_ip", "srcaddr", "ip", "remote_ip"),
    "dst_ip": ("dst_ip", "dest_ip", "destination_ip", "dstaddr", "target_ip"),
    "dst_port": ("dst_port", "dest_port", "destination_port", "port"),
    "device": ("device", "host", "hostname", "computer", "device_name", "endpoint"),
    "process": ("process", "process_name", "image", "command_line", "cmdline"),
    "parent_process": ("parent_process", "parent_image", "parent"),
    "file_path": ("file_path", "file", "path", "target_file"),
    "resource": ("resource", "object", "target_resource", "bucket"),
    "action": ("action", "operation", "activity"),
    "outcome": ("outcome", "result", "status"),
    "session_id": ("session_id", "session", "logon_id", "sessionid"),
    "bytes_out": ("bytes_out", "bytes_sent", "sent_bytes", "bytes"),
    "message": ("message", "msg", "description", "details"),
    "gt_malicious": ("gt_malicious", "is_malicious", "label", "malicious"),
    "gt_incident": ("gt_incident", "incident_id"),
    "gt_stage": ("gt_stage", "attack_stage", "stage"),
}

CANONICAL_TYPES = {
    "login_success", "login_failure", "logout", "privilege_change", "account_change", "process_start",
    "network_connection", "file_access", "file_modify", "dns_query", "cloud_api", "alert", "other",
}

_TYPE_MAP = {
    "4624": "login_success", "logon": "login_success", "login": "login_success", "authentication_success": "login_success",
    "auth_success": "login_success", "signin": "login_success", "sign_in": "login_success",
    "4625": "login_failure", "failed_login": "login_failure", "login_failed": "login_failure", "logon_failure": "login_failure",
    "authentication_failure": "login_failure", "auth_failure": "login_failure", "auth_fail": "login_failure",
    "4634": "logout", "logoff": "logout",
    "4672": "privilege_change", "4728": "privilege_change", "4732": "privilege_change", "privilege_escalation": "privilege_change",
    "sudo": "privilege_change", "role_assignment": "privilege_change", "group_membership_change": "privilege_change",
    "4720": "account_change", "4722": "account_change", "4738": "account_change", "user_created": "account_change",
    "4688": "process_start", "process_creation": "process_start", "process": "process_start", "exec": "process_start",
    "connection": "network_connection", "netflow": "network_connection", "firewall": "network_connection",
    "network": "network_connection", "conn": "network_connection",
    "file_read": "file_access", "file_open": "file_access", "file_write": "file_modify", "file_delete": "file_modify",
    "file_create": "file_modify", "dns": "dns_query", "api_call": "cloud_api", "cloudtrail": "cloud_api",
    "ids_alert": "alert", "security_alert": "alert", "detection": "alert",
}

SUCCESS_OUTCOMES = {"success", "succeeded", "allowed", "allow", "ok", "accepted", "permitted", "established"}
FAILURE_OUTCOMES = {"failure", "failed", "fail", "denied", "deny", "blocked", "rejected", "error"}

SUSPICIOUS_PROCESS = re.compile(
    r"(mimikatz|procdump|psexec|certutil.+(urlcache|decode)|rundll32|regsvr32|mshta|"
    r"powershell.+(-enc|-encodedcommand|downloadstring|iex)|bitsadmin|wmic.+process\s+call|vssadmin.+delete|nc(\.exe)?\s+-e)",
    re.I,
)
# Commands that disable recovery, or clear logs and stop protection
RECOVERY_INHIBIT = re.compile(r"(vssadmin.+delete|wbadmin.+delete|bcdedit.+recoveryenabled\s+no|shadowcopy.+delete|"
                              r"\b(btrfs|zfs|lvremove)\b.+snap)", re.I)
LOG_TAMPER = re.compile(r"(wevtutil(\.exe)?\s+(cl|clear-log)|clear-eventlog|auditpol.+(/clear|disable)|disablerealtimemonitoring|"
                        r"(sc|net)(\.exe)?\s+stop\s+(windefend|sense|eventlog|auditd)|systemctl\s+(stop|disable)\s+(auditd|rsyslog)|"
                        r"\brm\b.+/var/log|history\s+-c)", re.I)
COMMON_PORTS = {20, 21, 22, 25, 53, 80, 110, 123, 143, 389, 443, 445, 465, 587, 636, 993, 995, 1433, 3306, 3389, 5432, 8080, 8443}
SENSITIVE_PATH = re.compile(r"(/etc/shadow|/etc/passwd|sam$|ntds\.dit|\.ssh/|finance|payroll|confidential|secrets?)", re.I)

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MAX_LEN = {
    "event_uid": 128, "source": 32, "source_host": 128, "event_type": 48, "user": 128, "device": 128,
    "process": 255, "parent_process": 255, "file_path": 512, "resource": 255, "action": 64, "outcome": 32,
    "session_id": 128, "message": 4000, "gt_incident": 64, "gt_stage": 64,
}


@dataclass
class NormalizedRecord:
    fields: dict[str, Any]
    raw: dict[str, Any]
    transformations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class RecordRejected(ValueError):
    pass


def clean_str(v: Any, max_len: int | None = None) -> str | None:
    if v is None:
        return None
    if isinstance(v, float) and v != v:  # NaN from pandas
        return None
    # Printable strings contain no control characters, so the regex can be skipped for them.
    s = v.strip() if isinstance(v, str) and v.isprintable() else _CONTROL.sub("", str(v)).strip()
    if not s or s.lower() in {"nan", "none", "null", "-"}:
        return None
    return s[:max_len] if max_len else s


@lru_cache(maxsize=256)
def _lower_keys(keys: tuple[Any, ...]) -> dict[str, Any]:
    # Rows of one file share their columns, so the lower-cased lookup is built once per column set.
    return {str(k).strip().lower(): k for k in keys}


def pick(record: dict[str, Any], canonical: str) -> tuple[Any, str | None]:
    lower = _lower_keys(tuple(record))
    for alias in FIELD_ALIASES[canonical]:
        if alias in lower:
            val = record[lower[alias]]
            if clean_str(val) is not None:
                return val, lower[alias]
    return None, None


def parse_timestamp(value: Any, now: datetime | None = None) -> tuple[datetime | None, str, str | None]:
    """Return (utc datetime | None, quality, raw string).

    Quality levels: exact (explicit timezone), assumed_utc (no timezone),
    coarse (date or minute precision only), skewed (in the future), missing.
    """
    now = now or datetime.now(UTC)
    raw = clean_str(value, 64)
    if raw is None:
        return None, "missing", None
    dt: datetime | None = None
    quality = "exact"
    if re.fullmatch(r"\d{9,13}(\.\d+)?", raw):  # epoch seconds / milliseconds
        num = float(raw)
        if num > 1e11:
            num /= 1000.0
        dt = datetime.fromtimestamp(num, tz=UTC)
    else:
        s = raw.replace("Z", "+00:00").replace("z", "+00:00")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)? ?[+-]\d{4}", s):
            s = s[:-2] + ":" + s[-2:]
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            for fmt in ("%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%b %d %Y %H:%M:%S",
                        "%d-%b-%Y %H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M"):
                try:
                    dt = datetime.strptime(raw, fmt)
                    break
                except ValueError:
                    continue
        if dt is None:
            return None, "missing", raw
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
            quality = "assumed_utc"
        else:
            dt = dt.astimezone(UTC)
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw) or (
            re.search(r"\d:\d{2}", raw) and not re.search(r"\d:\d{2}:\d{2}", raw)
        ):
            quality = "coarse"
    if dt > now + timedelta(minutes=5):
        quality = "skewed"
    return dt, quality, raw


def canonical_event_type(raw_type: str | None, outcome: str | None) -> tuple[str, str | None]:
    if not raw_type:
        return "other", "event_type missing; set to 'other'"
    t = raw_type.strip().lower().replace(" ", "_").replace("-", "_")
    if t in CANONICAL_TYPES:
        ct = t
    elif t in _TYPE_MAP:
        ct = _TYPE_MAP[t]
    else:
        ct = next((v for k, v in _TYPE_MAP.items() if not k.isdigit() and k in t), "other")
    if ct == "login_success" and outcome and outcome.lower() in FAILURE_OUTCOMES:
        ct = "login_failure"
    note = None if ct == t else f"event_type '{raw_type}' mapped to '{ct}'"
    return ct, note


def classify_severity(f: dict[str, Any]) -> str:
    """Rule-based severity for records that do not carry one. Transparent and documented."""
    et = f["event_type"]
    outcome = (f.get("outcome") or "").lower()
    proc = " ".join(filter(None, [f.get("process"), f.get("message")]))
    if et == "alert":
        return "high"
    if et == "privilege_change":
        return "high" if outcome not in FAILURE_OUTCOMES else "medium"
    if et == "process_start" and SUSPICIOUS_PROCESS.search(proc):
        return "high"
    if et == "network_connection":
        if (f.get("bytes_out") or 0) >= 50_000_000:
            return "high"
        if f.get("dst_port") and f["dst_port"] not in COMMON_PORTS:
            return "medium"
        return "info"
    if et in {"file_access", "file_modify"} and f.get("file_path") and SENSITIVE_PATH.search(f["file_path"]):
        return "medium"
    if et == "account_change":
        return "medium"
    if et == "login_failure":
        return "low"
    return "info"


def _to_int(v: Any) -> int | None:
    s = clean_str(v)
    if s is None:
        return None
    try:
        return int(float(s))
    except ValueError:
        return None


def _to_bool(v: Any) -> bool | None:
    s = clean_str(v)
    if s is None:
        return None
    if s.lower() in {"1", "true", "yes", "malicious", "attack", "y"}:
        return True
    if s.lower() in {"0", "false", "no", "benign", "normal", "n"}:
        return False
    return None


def normalize_record(record: dict[str, Any], row_number: int, now: datetime | None = None) -> NormalizedRecord:
    if not isinstance(record, dict):
        raise RecordRejected(f"row {row_number}: record is not an object")
    tr: list[str] = []
    warnings: list[str] = []
    f: dict[str, Any] = {}

    for key in ("event_uid", "source", "source_host", "action", "outcome", "message", "resource", "session_id",
                "process", "parent_process", "gt_incident", "gt_stage"):
        val, _ = pick(record, key)
        f[key] = clean_str(val, MAX_LEN.get(key))

    raw_type, _ = pick(record, "event_type")
    et, note = canonical_event_type(clean_str(raw_type, 48), f["outcome"])
    f["event_type"] = et
    if note:
        tr.append(note)

    ts_val, _ = pick(record, "timestamp")
    ts, quality, ts_raw = parse_timestamp(ts_val, now)
    f["timestamp"], f["timestamp_quality"], f["timestamp_raw"] = ts, quality, ts_raw
    if quality != "exact":
        tr.append(f"timestamp quality '{quality}'")

    user_raw, _ = pick(record, "user")
    nu = normalize_user(clean_str(user_raw, 128))
    f["user_name"] = nu[0] if nu else None
    if nu and nu[2] != "exact":
        tr.append(f"user '{user_raw}' normalized via {nu[2]}")

    for key in ("src_ip", "dst_ip"):
        v, _ = pick(record, key)
        cv = clean_str(v, 64)
        ip = normalize_ip(cv)
        f[key] = ip[0] if ip else None
        if cv and not ip:
            warnings.append(f"invalid {key} '{cv[:40]}' discarded")

    dev_raw, _ = pick(record, "device")
    nd = normalize_device(clean_str(dev_raw, 128))
    f["device"] = nd[0] if nd else None
    if nd and nd[2] not in ("exact", "lowercase"):
        tr.append(f"device '{dev_raw}' normalized via {nd[2]}")

    fp_raw, _ = pick(record, "file_path")
    fp = normalize_path(clean_str(fp_raw, 512))
    f["file_path"] = fp[0] if fp else None

    port_val, _ = pick(record, "dst_port")
    port = _to_int(port_val)
    f["dst_port"] = port if port is not None and 0 <= port <= 65535 else None
    if port is not None and f["dst_port"] is None:
        warnings.append(f"invalid port {port} discarded")
    bytes_val, _ = pick(record, "bytes_out")
    b = _to_int(bytes_val)
    f["bytes_out"] = b if b is not None and b >= 0 else None

    sev_val, _ = pick(record, "severity")
    sev = (clean_str(sev_val) or "").lower()
    sev = {"informational": "info", "warning": "medium", "warn": "medium", "error": "high", "crit": "critical"}.get(sev, sev)
    if sev not in {"info", "low", "medium", "high", "critical"}:
        sev = classify_severity(f)
        tr.append(f"severity classified by rules as '{sev}'")
    f["severity"] = sev

    f["source"] = (f["source"] or "unknown").lower()[:32]
    gt, _ = pick(record, "gt_malicious")
    f["gt_malicious"] = _to_bool(gt)

    if not any(f.get(k) for k in ("user_name", "src_ip", "dst_ip", "device")):
        raise RecordRejected(f"row {row_number}: no entity (user, src_ip, dst_ip or device) present")
    if f["event_type"] == "other" and not raw_type:
        raise RecordRejected(f"row {row_number}: missing event_type")

    if not f["event_uid"]:
        f["event_uid"] = f"row-{row_number}"
        tr.append("event_uid generated from row number")

    f["content_hash"] = content_hash(f)
    raw = {str(k)[:64]: _raw_value(v) for k, v in list(record.items())[:80]}
    return NormalizedRecord(fields=f, raw=raw, transformations=tr, warnings=warnings)


def _raw_value(v: Any) -> Any:
    """Preserve the original value as faithfully as JSON allows."""
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        return None if v != v else v
    return clean_str(v, 2000) if not isinstance(v, str) else v[:2000]


def content_hash(f: dict[str, Any]) -> str:
    """Hash of the semantic content (excludes event_uid) used for duplicate detection.
    Timestamps are truncated to the second so forwarder re-emissions collapse."""
    ts = f["timestamp"].replace(microsecond=0).isoformat() if f.get("timestamp") else ""
    parts = [ts, f.get("event_type"), f.get("user_name"), f.get("src_ip"), f.get("dst_ip"), f.get("dst_port"),
             f.get("device"), (f.get("process") or "").lower(), f.get("file_path"), (f.get("outcome") or "").lower(),
             f.get("session_id"), f.get("bytes_out")]
    return hashlib.sha256("|".join("" if p is None else str(p) for p in parts).encode()).hexdigest()
