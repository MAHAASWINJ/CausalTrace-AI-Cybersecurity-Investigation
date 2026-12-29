"""Entity normalization and extraction.

Every normalization is recorded with a match-confidence and a label for the
transformation applied, so analysts can see why ``CORP\\Alice`` and
``alice@corp.example`` were treated as the same principal.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.engine.types import Evidence

_WS = re.compile(r"\s+")
# First executable-looking token: "C:\Program Files\x\app.exe -a" -> "app.exe"
_EXE = re.compile(r"([^\\/\"\s][^\\/\"]*?\.(?:exe|com|bat|cmd|ps1|sh|py|bin|dll|scr))(?=$|[\s\"])", re.I)


@dataclass(frozen=True)
class NormalizedEntity:
    entity_type: str
    value: str
    raw_value: str
    role: str
    match_confidence: float
    normalization: str

    @property
    def key(self) -> str:
        return f"{self.entity_type}:{self.value}"


# Normalizers are pure and see the same values over and over in a log file, so results are cached.
@lru_cache(maxsize=65536)
def normalize_user(raw: str | None) -> tuple[str, float, str] | None:
    if not raw or not str(raw).strip():
        return None
    s = _WS.sub("", str(raw)).strip()
    conf, how = 1.0, "exact"
    if "\\" in s:  # DOMAIN\user
        s = s.split("\\", 1)[1]
        conf, how = 0.9, "strip_domain_prefix"
    if "@" in s:  # UPN
        s = s.split("@", 1)[0]
        conf, how = 0.9, "strip_upn_suffix"
    low = s.lower()
    if low != s and how == "exact":
        how, conf = "lowercase", 0.98
    return (low, conf, how) if low else None


@lru_cache(maxsize=65536)
def normalize_ip(raw: str | None) -> tuple[str, float, str] | None:
    if not raw or not str(raw).strip():
        return None
    s = str(raw).strip()
    if s.startswith("[") and "]" in s:
        s = s[1 : s.index("]")]
    elif s.count(":") == 1 and "." in s:  # ipv4:port
        s = s.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return str(ip.ipv4_mapped), 0.95, "ipv4_mapped"
    out = str(ip)
    return out, 1.0 if out == s else 0.97, "exact" if out == s else "canonical_ip"


@lru_cache(maxsize=65536)
def normalize_device(raw: str | None) -> tuple[str, float, str] | None:
    if not raw or not str(raw).strip():
        return None
    s = str(raw).strip().lower()
    conf, how = 1.0, "exact" if s == str(raw).strip() else "lowercase"
    if "." in s and not _looks_like_ip(s):
        s = s.split(".", 1)[0]
        conf, how = 0.9, "strip_fqdn"
    return s, conf, how


@lru_cache(maxsize=65536)
def normalize_process(raw: str | None) -> tuple[str, float, str] | None:
    if not raw or not str(raw).strip():
        return None
    s = str(raw).strip()
    m = _EXE.search(s)
    if m:
        exe = m.group(1).lower()
    else:
        exe = re.split(r"[\\/]", s.strip('"').split(" ", 1)[0])[-1].lower()
    if not exe:
        return None
    return (exe, 1.0, "exact") if exe == s else (exe, 0.95, "executable_basename")


@lru_cache(maxsize=65536)
def normalize_path(raw: str | None) -> tuple[str, float, str] | None:
    if not raw or not str(raw).strip():
        return None
    s = str(raw).strip().replace("\\", "/").lower()
    return s, 0.98, "path_normalized"


def _looks_like_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# Explicit internal ranges. Python's ``is_private`` also returns True for the RFC 5737
# documentation blocks (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which example and
# synthetic data use as stand-ins for internet addresses, so it is not used here.
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10",
)]


def is_private_ip(ip: str | None) -> bool | None:
    """True for RFC 1918 / CGNAT / loopback / link-local / ULA addresses; None if unparseable."""
    if not ip:
        return None
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return any(a.version == n.version and a in n for n in _INTERNAL_NETS)


def extract_entities(
    *,
    user: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    device: str | None = None,
    process: str | None = None,
    parent_process: str | None = None,
    file_path: str | None = None,
    resource: str | None = None,
    session_id: str | None = None,
) -> list[NormalizedEntity]:
    out: list[NormalizedEntity] = []

    def add(etype: str, raw: str | None, role: str, fn) -> None:
        res = fn(raw)
        if res:
            value, conf, how = res
            out.append(NormalizedEntity(etype, value[:500], str(raw)[:500], role, conf, how))

    add("user", user, "actor", normalize_user)
    add("ip", src_ip, "source", normalize_ip)
    add("ip", dst_ip, "destination", normalize_ip)
    add("device", device, "host", normalize_device)
    add("process", process, "process", normalize_process)
    add("process", parent_process, "parent_process", normalize_process)
    add("file", file_path, "target", normalize_path)
    if resource and str(resource).strip():
        r = str(resource).strip()
        out.append(NormalizedEntity("resource", r.lower()[:500], r[:500], "target", 1.0, "lowercase"))
    if session_id and str(session_id).strip():
        s = str(session_id).strip()
        out.append(NormalizedEntity("session", s[:500], s[:500], "session", 1.0, "exact"))
    return out


def evidence_entities(ev: Evidence) -> dict[str, str]:
    """Map of role -> entity key for an Evidence record (already normalized at ingest)."""
    keys: dict[str, str] = {}
    if ev.user:
        keys["user"] = f"user:{ev.user}"
    if ev.src_ip:
        keys["src_ip"] = f"ip:{ev.src_ip}"
    if ev.dst_ip:
        keys["dst_ip"] = f"ip:{ev.dst_ip}"
    if ev.device:
        keys["device"] = f"device:{ev.device}"
    if ev.process:
        p = normalize_process(ev.process)
        if p:
            keys["process"] = f"process:{p[0]}@{ev.device or '?'}"
    if ev.file_path:
        keys["file"] = f"file:{ev.file_path.replace(chr(92), '/').lower()}"
    if ev.resource:
        keys["resource"] = f"resource:{ev.resource.lower()}"
        if ev.event_type == "account_change" and ev.resource.lower().startswith("user:"):
            target = normalize_user(ev.resource[5:])  # links the change to the account's own activity
            if target:
                keys["target_user"] = f"user:{target[0]}"
    if ev.session_id:
        keys["session"] = f"session:{ev.session_id}"
    return keys
