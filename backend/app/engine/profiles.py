"""Behavioural baselines derived from the surrounding event history.

Profiles answer questions such as "has this user used this device before?" or
"does this account routinely make privilege changes?". They are computed only
from observed events (never from labels).

Habitual-behaviour checks are *leave-day-out*: behaviour counts as habitual for
an event only if it was observed on at least ``min_days`` other calendar days.
An incident therefore cannot make its own behaviour look normal, while routine
behaviour that happens to be under investigation is still recognised.
"""
from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime

from app.engine.entities import is_private_ip
from app.engine.types import Evidence


def periodic_type(e: Evidence) -> str:
    """Activity signature used for periodicity: a recurring job connects to the *same* destination,
    so network connections are keyed by destination as well as by type."""
    if e.event_type == "network_connection" and e.dst_ip:
        return f"network_connection->{e.dst_ip}"
    return e.event_type


def _day(at: datetime | date | None) -> date | None:
    if at is None:
        return None
    return at.date() if isinstance(at, datetime) else at


@dataclass
class Profile:
    user_device_days: dict[str, dict[str, set]] = field(default_factory=lambda: defaultdict(lambda: defaultdict(set)))
    user_ip_days: dict[str, dict[str, set]] = field(default_factory=lambda: defaultdict(lambda: defaultdict(set)))
    user_hours: dict[str, float] = field(default_factory=dict)
    priv_actor_days: dict[str, set] = field(default_factory=lambda: defaultdict(set))
    device_ip: dict[str, str] = field(default_factory=dict)
    periodic: dict[tuple[str, str], float] = field(default_factory=dict)  # (actor, type) -> usual hour
    activity: Counter = field(default_factory=Counter)
    min_days: int = 1
    _ip_users: dict[str, list[set]] | None = field(default=None, repr=False)

    @staticmethod
    def _other_days(days: set, at) -> int:
        d = _day(at)
        return len(days - {d}) if d else len(days)

    def habitual_device(self, user: str | None, device: str | None, at=None) -> bool:
        if not (user and device):
            return False
        return self._other_days(self.user_device_days.get(user, {}).get(device, set()), at) >= self.min_days

    def habitual_ip(self, user: str | None, ip: str | None, at=None) -> bool:
        if not (user and ip):
            return False
        return self._other_days(self.user_ip_days.get(user, {}).get(ip, set()), at) >= self.min_days

    def regular_users_of(self, ip: str | None, at=None) -> int:
        """Accounts that logged on from ``ip`` on other days: many for a jump host, terminal server or proxy."""
        if self._ip_users is None:
            self._ip_users = defaultdict(list)
            for ips in self.user_ip_days.values():
                for address, days in ips.items():
                    self._ip_users[address].append(days)
        return sum(1 for days in self._ip_users.get(ip, ()) if self._other_days(days, at) >= self.min_days)

    def habitual_privileged(self, user: str | None, at=None) -> bool:
        return bool(user) and self._other_days(self.priv_actor_days.get(user, set()), at) >= self.min_days

    def is_periodic(self, actor: str | None, event_type: str, hour: float | None = None) -> bool:
        """True if ``actor`` (user, or device for user-less records) performs ``event_type`` at a
        consistent time on several days and, when ``hour`` is given, this occurrence is within
        one hour of that usual time."""
        usual = self.periodic.get((actor, event_type)) if actor else None
        if usual is None:
            return False
        if hour is None:
            return True
        d = abs(hour - usual)
        return min(d, 24 - d) <= 1.0


def build_profile(history: list[Evidence]) -> Profile:
    p = Profile()
    hours: dict[str, list[float]] = defaultdict(list)
    occurrences: dict[tuple[str, str], list[tuple[str, float]]] = defaultdict(list)
    dev_ip_votes: dict[str, Counter] = defaultdict(Counter)
    for e in history:
        if e.is_duplicate:
            continue
        key = e.user or e.device
        if key:
            p.activity[key] += 1
        day = _day(e.timestamp)
        if e.timestamp and key:
            h = e.timestamp.hour + e.timestamp.minute / 60
            if e.user:
                hours[e.user].append(h)
            occurrences[(key, periodic_type(e))].append((day.isoformat(), h))
        if day and e.user and e.event_type in ("login_success", "file_access", "process_start") and e.device:
            p.user_device_days[e.user][e.device].add(day)
        if day and e.user and e.src_ip and e.event_type in ("login_success", "login_failure"):
            p.user_ip_days[e.user][e.src_ip].add(day)
        if day and e.user and e.event_type in ("privilege_change", "account_change"):
            p.priv_actor_days[e.user].add(day)
        if e.device and e.src_ip and is_private_ip(e.src_ip) and e.event_type == "network_connection":
            dev_ip_votes[e.device][e.src_ip] += 1
    for u, hs in hours.items():
        p.user_hours[u] = statistics.median(hs)
    for dev, votes in dev_ip_votes.items():
        ip, n = votes.most_common(1)[0]
        if n >= 3 and n / sum(votes.values()) >= 0.8:
            p.device_ip[dev] = ip
    for key, occ in occurrences.items():
        days = {d for d, _ in occ}
        if len(days) >= 2:
            per_day = defaultdict(list)
            for d, h in occ:
                per_day[d].append(h)
            firsts = [min(v) for v in per_day.values()]
            if statistics.pstdev(firsts) <= 1.0 and len(occ) <= 4 * len(days):
                p.periodic[key] = statistics.mean(firsts)
    return p
