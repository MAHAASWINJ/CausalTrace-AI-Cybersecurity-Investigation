"""Reproducible synthetic security-event generator with ground truth.

Every record carries ``gt_malicious``/``gt_incident``/``gt_stage`` labels which
are used only for evaluation. All IP addresses outside RFC1918 ranges come
from the documentation blocks (RFC 5737: 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) so the data never references real hosts.

Scenarios
---------
normal               background activity only (with benign decoys)
suspicious_auth      password guessing followed by a successful login
multi_stage          credential attack -> execution -> privilege change ->
                     lateral movement -> collection -> exfiltration
incomplete           multi_stage with missing log sources, missing fields and
                     timezone-less / coarse timestamps
contradictory        multi_stage with endpoint clock skew, duplicate
                     forwarding, a firewall/endpoint outcome conflict and a
                     device-IP mapping conflict
stolen_credentials   valid credentials of several users used from one workstation
ransomware           recovery disabled, logs cleared, then mass file encryption
persistence          a taken-over account creates a new account and uses it
insider              an employee copies sensitive files from the own device to outside
evasive              an intrusion made to avoid the templates: no guessing, renamed
                     tools, slow pace, transfer in pieces over port 443
combined             background + suspicious_auth + multi_stage on different users
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

SCENARIOS = ("normal", "suspicious_auth", "multi_stage", "incomplete", "contradictory", "combined",
             "stolen_credentials", "ransomware", "persistence", "insider", "evasive")

TRUE_HYPOTHESIS = {
    "normal": None,
    "suspicious_auth": "credential_compromise",
    "multi_stage": "multi_stage_intrusion",
    "incomplete": "multi_stage_intrusion",
    "contradictory": "multi_stage_intrusion",
    "stolen_credentials": "stolen_credentials",
    "ransomware": "ransomware",
    "persistence": "account_persistence",
    "insider": "insider_data_theft",
    "evasive": "multi_stage_intrusion",
}

FIRST = ["alice", "bob", "carol", "david", "erin", "frank", "grace", "heidi", "ivan", "judy", "kevin", "laura",
         "mallory", "nina", "oscar", "peggy", "quinn", "rupert", "sybil", "trent", "uma", "victor", "wendy",
         "xavier", "yara", "zane", "amir", "bea", "chen", "dina"]
LAST = ["smith", "jones", "patel", "garcia", "kim", "nguyen", "silva", "müller", "rossi", "okafor", "haddad",
        "tanaka", "ivanova", "cohen", "dubois", "kowalski"]
APPS = ["outlook.exe", "chrome.exe", "excel.exe", "winword.exe", "teams.exe", "explorer.exe", "acrord32.exe"]
DEPTS = ["finance", "hr", "engineering", "sales", "legal", "ops"]
SERVERS = {
    "srv-file01": ("10.0.5.10", 445),
    "srv-app01": ("10.0.5.11", 443),
    "srv-db01": ("10.0.5.12", 1433),
    "dc01": ("10.0.5.2", 389),
}
BACKUP_HOST, BACKUP_IP = "srv-backup01", "10.0.5.30"
ATTACKER_IP, C2_IP, VPN_POOL_IP = "203.0.113.45", "203.0.113.80", "10.8.0.45"


@dataclass
class Person:
    name: str
    device: str
    ip: str
    remote: bool
    admin: bool = False


@dataclass
class GeneratedDataset:
    scenario: str
    seed: int
    records: list[dict[str, Any]]
    truth: dict[str, Any] = field(default_factory=dict)


class _Gen:
    def __init__(self, seed: int, start: datetime, days: int, n_users: int):
        self.rng = random.Random(seed)
        self.seed = seed
        self.start = start
        self.days = days
        self.counter = 0
        self.records: list[dict[str, Any]] = []
        names = set()
        self.people: list[Person] = []
        while len(self.people) < n_users:
            n = f"{self.rng.choice(FIRST)}.{self.rng.choice(LAST)}"
            if n in names:
                continue
            names.add(n)
            i = len(self.people)
            remote = self.rng.random() < 0.2
            self.people.append(Person(n, f"ws-{i + 1:03d}", f"10.0.1.{20 + i}", remote))
        self.admins = [Person("it.admin1", "adm-01", "10.0.2.10", False, True),
                       Person("it.admin2", "adm-02", "10.0.2.11", False, True)]

    # -- helpers ---------------------------------------------------------
    def uid(self) -> str:
        self.counter += 1
        return f"evt-{self.seed}-{self.counter:06d}"

    def sid(self) -> str:
        return f"S-{self.rng.getrandbits(40):010x}"

    def emit(self, ts: datetime, event_type: str, *, source: str, malicious: bool = False, incident: str | None = None,
             stage: str | None = None, **fields: Any) -> dict[str, Any]:
        rec = {
            "event_id": self.uid(),
            "timestamp": ts.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "event_type": event_type,
            "source": source,
            "source_host": {"auth": "idp-01", "endpoint": "edr-collector", "network": "fw-edge-01",
                            "cloud": "cloud-audit", "app": "app-logs"}.get(source, "collector"),
            "gt_malicious": malicious,
            "gt_incident": incident,
            "gt_stage": stage,
        }
        rec.update({k: v for k, v in fields.items() if v is not None})
        self.records.append(rec)
        return rec

    def jitter(self, minutes: float) -> timedelta:
        return timedelta(seconds=self.rng.gauss(0, minutes * 60))

    # -- background ------------------------------------------------------
    def background(self) -> None:
        for d in range(self.days):
            day = self.start + timedelta(days=d)
            weekend = day.weekday() >= 5
            for p in self.people:
                if weekend and self.rng.random() > 0.15:
                    continue
                self._workday(p, day)
            for a in self.admins:
                if not weekend:
                    self._admin_day(a, day)
            self._backup_job(day)
            if self.rng.random() < 0.5:  # a traveller signs in from a new (benign) location
                p = self.rng.choice(self.people)
                t = day + timedelta(hours=self.rng.uniform(7, 20))
                self.emit(t, "login_success", source="auth", user=p.name, src_ip=f"198.51.100.{self.rng.randint(150, 250)}",
                          device=f"{p.device}-laptop", outcome="success", session_id=self.sid(), stage="benign_travel",
                          message="VPN sign-in from new location")

    def _workday(self, p: Person, day: datetime) -> None:
        r = self.rng
        arrive = day + timedelta(hours=8, minutes=max(0, r.gauss(60, 35)))
        leave = day + timedelta(hours=17, minutes=r.gauss(20, 35))
        src_ip = f"198.51.100.{10 + int(p.ip.split('.')[-1])}" if p.remote else p.ip
        sess = self.sid()
        if r.random() < 0.08:  # typo
            for k in range(r.randint(1, 2)):
                self.emit(arrive - timedelta(seconds=40 - 15 * k), "login_failure", source="auth", user=p.name,
                          src_ip=src_ip, device=p.device, outcome="failure", stage="benign_user_error",
                          message="Bad password")
        self.emit(arrive, "login_success", source="auth", user=p.name, src_ip=src_ip, device=p.device,
                  outcome="success", session_id=sess, message="Interactive sign-in")
        span = (leave - arrive).total_seconds()
        for _ in range(r.randint(3, 8)):
            t = arrive + timedelta(seconds=r.uniform(30, span))
            self.emit(t, "process_start", source="endpoint", user=p.name, device=p.device, process=r.choice(APPS),
                      parent_process="explorer.exe", session_id=sess, outcome="success")
        for _ in range(r.randint(5, 14)):
            t = arrive + timedelta(seconds=r.uniform(30, span))
            if r.random() < 0.6:
                host, (ip, port) = r.choice(list(SERVERS.items()))
            else:
                ip, port = f"192.0.2.{r.randint(1, 254)}", r.choice([443, 443, 443, 80, 53])
            self.emit(t, "network_connection", source="network", user=None, device=p.device, src_ip=p.ip, dst_ip=ip,
                      dst_port=port, bytes_out=int(r.lognormvariate(10, 1.3)), outcome="allowed")
        dept = r.choice(DEPTS)
        for _ in range(r.randint(2, 6)):
            t = arrive + timedelta(seconds=r.uniform(60, span))
            self.emit(t, "file_access", source="endpoint", user=p.name, device=p.device, src_ip=p.ip,
                      resource="srv-file01", file_path=f"/shares/{dept}/doc_{r.randint(1, 400)}.docx",
                      action="read", outcome="success", session_id=sess)
        self.emit(leave, "logout", source="auth", user=p.name, src_ip=src_ip, device=p.device, session_id=sess,
                  outcome="success")

    def _admin_day(self, a: Person, day: datetime) -> None:
        r = self.rng
        t0 = day + timedelta(hours=9, minutes=r.uniform(0, 60))
        sess = self.sid()
        self.emit(t0, "login_success", source="auth", user=a.name, src_ip=a.ip, device=a.device, outcome="success",
                  session_id=sess, stage="benign_admin")
        for _ in range(r.randint(0, 2)):
            t = t0 + timedelta(hours=r.uniform(0.5, 6))
            target = r.choice(self.people).name
            self.emit(t, "privilege_change", source="auth", user=a.name, device=a.device, src_ip=a.ip,
                      action="add_member", resource="group:helpdesk-operators", outcome="success",
                      message=f"Added {target} to helpdesk-operators (ticket CHG-{r.randint(1000, 9999)})",
                      process="mmc.exe", session_id=sess, stage="benign_admin")
        for host in r.sample(sorted(SERVERS), k=r.randint(1, 2)):
            t = t0 + timedelta(hours=r.uniform(0.2, 7))
            self.emit(t, "login_success", source="auth", user=a.name, src_ip=a.ip, device=host, outcome="success",
                      session_id=self.sid(), message="Remote administrative logon", stage="benign_admin")

    def _backup_job(self, day: datetime) -> None:
        t = day + timedelta(hours=2, minutes=self.rng.uniform(0, 4))
        sess = self.sid()
        self.emit(t, "login_success", source="auth", user="svc_backup", src_ip="10.0.5.20", device="srv-file01",
                  outcome="success", session_id=sess, message="Service logon", stage="benign_scheduled_job")
        self.emit(t + timedelta(seconds=20), "process_start", source="endpoint", user="svc_backup", device="srv-file01",
                  process="robocopy.exe /MIR \\\\srv-file01\\shares \\\\srv-backup01\\vault", parent_process="taskeng.exe",
                  session_id=sess, outcome="success", stage="benign_scheduled_job")
        self.emit(t + timedelta(minutes=self.rng.uniform(25, 40)), "network_connection", source="network",
                  device="srv-file01", src_ip="10.0.5.10", dst_ip=BACKUP_IP, dst_port=445,
                  bytes_out=int(self.rng.uniform(1.5e9, 2.5e9)), outcome="allowed", stage="benign_scheduled_job")

    # -- incidents -------------------------------------------------------
    def incident_time(self) -> datetime:
        d = min(1, self.days - 1)
        return self.start + timedelta(days=d, hours=self.rng.choice([1, 2, 3, 13, 14, 19, 22, 23]),
                                      minutes=self.rng.uniform(0, 50))

    def suspicious_auth(self, victim: Person, inc: str, t0: datetime) -> list[dict[str, Any]]:
        r, out, t = self.rng, [], t0
        spray = r.sample([p for p in self.people if p is not victim], k=min(4, len(self.people) - 1))
        for _ in range(r.randint(25, 45)):
            t += timedelta(seconds=r.uniform(4, 20))
            target = victim if r.random() < 0.75 else r.choice(spray)
            out.append(self.emit(t, "login_failure", source="auth", user=target.name, src_ip=ATTACKER_IP, device="vpn-gw01",
                                 outcome="failure", malicious=True, incident=inc, stage="credential_attack",
                                 message="Invalid credentials"))
        t += timedelta(seconds=r.uniform(10, 40))
        sess = self.sid()
        out.append(self.emit(t, "login_success", source="auth", user=victim.name, src_ip=ATTACKER_IP, device="vpn-gw01",
                             outcome="success", session_id=sess, malicious=True, incident=inc, stage="initial_access",
                             message="VPN sign-in"))
        for _ in range(r.randint(3, 6)):
            t += timedelta(seconds=r.uniform(20, 120))
            out.append(self.emit(t, "file_access", source="endpoint", user=victim.name, device="srv-file01",
                                 src_ip=VPN_POOL_IP, resource="srv-file01",
                                 file_path=f"/shares/finance/payroll_{r.randint(2024, 2026)}_{r.randint(1, 12):02d}.xlsx",
                                 action="read", outcome="success", session_id=sess, malicious=True, incident=inc,
                                 stage="post_access"))
        return out

    def multi_stage(self, victim: Person, inc: str, t0: datetime) -> dict[str, list[dict[str, Any]]]:
        r = self.rng
        stages: dict[str, list[dict[str, Any]]] = {}
        t = t0
        cred = []
        for _ in range(r.randint(15, 25)):
            t += timedelta(seconds=r.uniform(4, 15))
            cred.append(self.emit(t, "login_failure", source="auth", user=victim.name, src_ip=ATTACKER_IP,
                                  device="vpn-gw01", outcome="failure", malicious=True, incident=inc,
                                  stage="credential_attack", message="Invalid credentials"))
        stages["credential_attack"] = cred
        t += timedelta(seconds=r.uniform(10, 40))
        vpn_sess = self.sid()
        acc = [self.emit(t, "login_success", source="auth", user=victim.name, src_ip=ATTACKER_IP, device="vpn-gw01",
                         outcome="success", session_id=vpn_sess, malicious=True, incident=inc, stage="initial_access",
                         message="VPN sign-in")]
        t += timedelta(minutes=r.uniform(1, 3))
        ws_sess = self.sid()
        acc.append(self.emit(t, "login_success", source="auth", user=victim.name, src_ip=VPN_POOL_IP, device=victim.device,
                             outcome="success", session_id=ws_sess, malicious=True, incident=inc, stage="initial_access",
                             message="Remote interactive logon (RDP)"))
        stages["initial_access"] = acc
        t += timedelta(minutes=r.uniform(1, 4))
        exe = [self.emit(t, "process_start", source="endpoint", user=victim.name, device=victim.device,
                         process="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA",
                         parent_process="cmd.exe", session_id=ws_sess, outcome="success", malicious=True, incident=inc,
                         stage="execution")]
        t += timedelta(seconds=r.uniform(20, 60))
        exe.append(self.emit(t, "network_connection", source="endpoint", user=victim.name, device=victim.device,
                             src_ip=victim.ip, dst_ip=C2_IP, dst_port=8443, process="powershell.exe",
                             bytes_out=int(r.uniform(2e3, 2e4)), outcome="established", session_id=ws_sess,
                             malicious=True, incident=inc, stage="execution"))
        stages["execution"] = exe
        t += timedelta(minutes=r.uniform(2, 6))
        priv = [self.emit(t, "process_start", source="endpoint", user=victim.name, device=victim.device,
                          process="net.exe localgroup administrators " + victim.name + " /add",
                          parent_process="powershell.exe", session_id=ws_sess, outcome="success", malicious=True,
                          incident=inc, stage="privilege_escalation")]
        t += timedelta(seconds=r.uniform(2, 10))
        priv.append(self.emit(t, "privilege_change", source="auth", user=victim.name, device=victim.device,
                              src_ip=victim.ip, action="add_member", resource="group:administrators",
                              outcome="success", session_id=ws_sess, malicious=True, incident=inc,
                              stage="privilege_escalation", message=f"{victim.name} added to local administrators"))
        stages["privilege_escalation"] = priv
        lat = []
        for host in ("srv-db01", "srv-file01"):
            t += timedelta(minutes=r.uniform(2, 8))
            lat.append(self.emit(t, "login_success", source="auth", user=victim.name, src_ip=victim.ip, device=host,
                                 outcome="success", session_id=self.sid(), malicious=True, incident=inc,
                                 stage="lateral_movement", message="Network logon"))
        stages["lateral_movement"] = lat
        col = []
        for _ in range(r.randint(18, 30)):
            t += timedelta(seconds=r.uniform(5, 25))
            col.append(self.emit(t, "file_access", source="endpoint", user=victim.name, device="srv-file01",
                                 src_ip=victim.ip, resource="srv-file01",
                                 file_path=f"/shares/{r.choice(['finance', 'legal', 'hr'])}/confidential_{r.randint(1, 900)}.pdf",
                                 action="read", outcome="success", malicious=True, incident=inc, stage="collection"))
        stages["collection"] = col
        t += timedelta(minutes=r.uniform(2, 6))
        exf_bytes = int(r.uniform(3e8, 8e8))
        exf = [self.emit(t, "process_start", source="endpoint", user=victim.name, device="srv-file01",
                         process="rclone.exe copy \\\\srv-file01\\shares remote:drop", parent_process="powershell.exe",
                         outcome="success", malicious=True, incident=inc, stage="exfiltration")]
        exf.append(self.emit(t + timedelta(seconds=5), "network_connection", source="network", device="srv-file01",
                             src_ip="10.0.5.10", dst_ip=C2_IP, dst_port=4444, bytes_out=exf_bytes, outcome="allowed",
                             malicious=True, incident=inc, stage="exfiltration"))
        exf.append(self.emit(t + timedelta(seconds=6), "network_connection", source="endpoint", user=victim.name,
                             device="srv-file01", src_ip="10.0.5.10", dst_ip=C2_IP, dst_port=4444, process="rclone.exe",
                             bytes_out=exf_bytes, outcome="established", malicious=True, incident=inc,
                             stage="exfiltration"))
        stages["exfiltration"] = exf
        return stages

    # -- further incidents: each returns its records --------------------
    def stolen_credentials(self, attacker: Person, inc: str, t0: datetime) -> list[dict[str, Any]]:
        r, out, t = self.rng, [], t0
        hosts = [p.device for p in self.people if p is not attacker] + sorted(SERVERS)
        for person in r.sample([p for p in self.people if p is not attacker], k=r.randint(4, 8)):
            for host in r.sample(hosts, k=r.randint(1, 3)):
                t += timedelta(minutes=r.uniform(1, 15))
                out.append(self.emit(t, "login_success", source="auth", user=person.name, src_ip=attacker.ip, device=host,
                                     outcome="success", session_id=self.sid(), malicious=True, incident=inc,
                                     stage="credential_use", message="Network logon"))
        return out

    def ransomware(self, victim: Person, inc: str, t0: datetime) -> list[dict[str, Any]]:
        r, t = self.rng, t0
        mark = {"malicious": True, "incident": inc, "outcome": "success", "user": victim.name}
        out = [self.emit(t, "login_success", source="auth", src_ip=VPN_POOL_IP, device="srv-file01", session_id=self.sid(),
                         stage="access", message="Remote interactive logon (RDP)", **mark)]
        commands = [r.choice(["vssadmin.exe delete shadows /all /quiet", "wbadmin delete catalog -quiet",
                              "bcdedit /set {default} recoveryenabled no"])]
        if r.random() < 0.6:
            commands.append(r.choice(["wevtutil.exe cl Security", "sc.exe stop WinDefend"]))
        for c in commands:
            t += timedelta(minutes=r.uniform(1, 5))
            out.append(self.emit(t, "process_start", source="endpoint", device="srv-file01", process=c,
                                 parent_process="cmd.exe", stage="preparation", **mark))
        ext = r.choice([".locked", ".encrypted", ".a7x", ".k3z9"])  # half of the runs use an unknown extension
        for i in range(r.randint(40, 90)):
            t += timedelta(seconds=r.uniform(0.5, 5))
            out.append(self.emit(t, "file_modify", source="endpoint", device="srv-file01", resource="srv-file01",
                                 file_path=f"/shares/{r.choice(DEPTS)}/doc_{i}.docx{ext}", action="write",
                                 stage="encryption", **mark))
        return out

    def persistence(self, victim: Person, inc: str, t0: datetime) -> list[dict[str, Any]]:
        r, t = self.rng, t0
        new = r.choice(["svc_update", "helpdesk2", "backup_adm", "sqlsvc1"])
        mark = {"malicious": True, "incident": inc, "outcome": "success"}
        out = [self.emit(t, "login_success", source="auth", user=victim.name, src_ip=ATTACKER_IP, device="vpn-gw01",
                         session_id=self.sid(), stage="access", message="VPN sign-in", **mark)]
        t += timedelta(minutes=r.uniform(3, 20))
        out.append(self.emit(t, "account_change", source="auth", user=victim.name, device="dc01", src_ip=VPN_POOL_IP,
                             action="create_user", resource=f"user:{new}", stage="account_created",
                             message=f"User account {new} created", **mark))
        for host in r.sample(sorted(SERVERS), k=r.randint(2, 4)):
            t += timedelta(minutes=r.uniform(5, 60))
            out.append(self.emit(t, "login_success", source="auth", user=new, src_ip=VPN_POOL_IP, device=host,
                                 session_id=self.sid(), stage="account_used", message="Network logon", **mark))
        return out

    def insider(self, person: Person, inc: str, t0: datetime) -> list[dict[str, Any]]:
        r, t = self.rng, t0
        mark = {"malicious": True, "incident": inc, "device": person.device}
        out = []
        for _ in range(r.randint(20, 45)):
            t += timedelta(seconds=r.uniform(5, 40))
            out.append(self.emit(t, "file_access", source="endpoint", user=person.name, src_ip=person.ip,
                                 resource="srv-file01", file_path=f"/shares/legal/confidential_{r.randint(1, 900)}.pdf",
                                 action="read", outcome="success", stage="collection", **mark))
        t += timedelta(minutes=r.uniform(3, 20))
        if r.random() < 0.5:
            for i in range(r.randint(3, 8)):
                out.append(self.emit(t + timedelta(seconds=10 * i), "file_modify", source="endpoint", user=person.name,
                                     file_path=f"E:/backup/archive_{i}.zip", action="write", outcome="success",
                                     stage="removal", **mark))
        else:
            out.append(self.emit(t, "network_connection", source="network", src_ip=person.ip,
                                 dst_ip=f"192.0.2.{r.randint(1, 254)}", dst_port=443, bytes_out=int(r.uniform(8e7, 6e8)),
                                 outcome="allowed", stage="removal", **mark))
        return out

    def evasive(self, victim: Person, inc: str, t0: datetime) -> list[dict[str, Any]]:
        r, t = self.rng, t0
        mark = {"malicious": True, "incident": inc, "outcome": "success", "user": victim.name}
        tool = f"{r.choice(['update', 'sync', 'svc', 'agent'])}{r.randint(10, 99)}.exe"
        out = [self.emit(t, "login_success", source="auth", src_ip=ATTACKER_IP, device="vpn-gw01", session_id=self.sid(),
                         stage="initial_access", message="VPN sign-in", **mark)]
        t += timedelta(minutes=r.uniform(20, 60))
        out.append(self.emit(t, "process_start", source="endpoint", device=victim.device, process=tool,
                             parent_process="explorer.exe", stage="execution", **mark))
        for host in ("srv-db01", "srv-file01"):
            t += timedelta(minutes=r.uniform(20, 70))
            out.append(self.emit(t, "login_success", source="auth", src_ip=victim.ip, device=host, session_id=self.sid(),
                                 stage="lateral_movement", message="Network logon", **mark))
        for _ in range(r.randint(8, 14)):
            t += timedelta(minutes=r.uniform(1, 5))
            out.append(self.emit(t, "file_access", source="endpoint", device="srv-file01", src_ip=victim.ip,
                                 resource="srv-file01", file_path=f"/shares/engineering/design_{r.randint(1, 400)}.docx",
                                 action="read", stage="collection", **mark))
        for _ in range(r.randint(4, 7)):  # pieces that stay below the size of a conspicuous transfer
            t += timedelta(minutes=r.uniform(5, 20))
            out.append(self.emit(t, "network_connection", source="network", device="srv-file01", src_ip="10.0.5.10",
                                 dst_ip=C2_IP, dst_port=443, bytes_out=int(r.uniform(1e6, 9e6)), outcome="allowed",
                                 malicious=True, incident=inc, stage="exfiltration"))
        return out


def generate(scenario: str, seed: int = 42, days: int = 3, n_users: int = 20,
             start: datetime | None = None) -> GeneratedDataset:
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario '{scenario}'; choose from {SCENARIOS}")
    start = start or datetime(2026, 11, 2, tzinfo=UTC)  # a Monday
    g = _Gen(seed, start, days, n_users)
    g.background()
    truth: dict[str, Any] = {"scenario": scenario, "seed": seed, "incidents": []}

    def add_truth(inc: str, hyp: str, recs: list[dict[str, Any]], victim: Person, notes: list[str] | None = None):
        truth["incidents"].append({
            "incident_id": inc, "true_hypothesis": hyp, "victim": victim.name,
            "event_uids": [x["event_id"] for x in recs], "stages": sorted({x["gt_stage"] for x in recs}),
            "notes": notes or [],
        })

    victims = g.rng.sample(g.people, k=2)
    if scenario in ("suspicious_auth", "combined"):
        inc = f"INC-{seed}-AUTH"
        recs = g.suspicious_auth(victims[0], inc, g.incident_time())
        add_truth(inc, "credential_compromise", recs, victims[0])
    if scenario in ("multi_stage", "incomplete", "contradictory", "combined"):
        inc = f"INC-{seed}-MS"
        victim = victims[1] if scenario == "combined" else victims[0]
        t0 = g.incident_time() + (timedelta(hours=3) if scenario == "combined" else timedelta())
        stages = g.multi_stage(victim, inc, t0)
        notes: list[str] = []
        if scenario == "incomplete":
            notes = _degrade_incomplete(g, stages)
        elif scenario == "contradictory":
            notes = _inject_contradictions(g, stages, victim)
        recs = [x for s in stages.values() for x in s if x in g.records]
        add_truth(inc, "multi_stage_intrusion", recs, victim, notes)

    if scenario in ("stolen_credentials", "ransomware", "persistence", "insider", "evasive"):
        inc = f"INC-{seed}-{scenario[:4].upper()}"
        recs = getattr(g, scenario)(victims[0], inc, g.incident_time())
        add_truth(inc, TRUE_HYPOTHESIS[scenario], recs, victims[0])

    g.records.sort(key=lambda x: x["timestamp"])
    truth["n_records"] = len(g.records)
    truth["n_malicious"] = sum(1 for x in g.records if x["gt_malicious"])
    return GeneratedDataset(scenario, seed, g.records, truth)


def _degrade_incomplete(g: _Gen, stages: dict[str, list[dict[str, Any]]]) -> list[str]:
    r = g.rng
    notes = []
    for rec in stages.pop("privilege_escalation"):
        g.records.remove(rec)
    notes.append("privilege_escalation telemetry absent (endpoint agent offline)")
    for rec in stages["initial_access"][:1]:
        g.records.remove(rec)
    stages["initial_access"] = stages["initial_access"][1:]
    notes.append("VPN authentication log missing (log source gap)")
    for rec in [x for s in stages.values() for x in s if x["source"] == "endpoint"]:
        if r.random() < 0.4:
            rec.pop("user", None)
        if r.random() < 0.5:  # timezone-less timestamp
            rec["timestamp"] = rec["timestamp"].replace("Z", "")
    notes.append("~40% of endpoint events lack the user field; ~50% lack timezone information")
    return notes


def _inject_contradictions(g: _Gen, stages: dict[str, list[dict[str, Any]]], victim: Person) -> list[str]:
    r = g.rng
    notes = []
    skew = timedelta(minutes=9)
    for rec in [x for s in stages.values() for x in s if x["source"] == "endpoint" and x.get("device") == victim.device]:
        ts = datetime.fromisoformat(rec["timestamp"].replace("Z", "+00:00")) - skew
        rec["timestamp"] = ts.isoformat(timespec="seconds").replace("+00:00", "Z")
    notes.append(f"endpoint clock on {victim.device} runs 9 minutes behind; execution appears before access")
    dups = []
    for rec in stages["credential_attack"] + stages["initial_access"]:
        if r.random() < 0.3:
            d = dict(rec)
            d["event_id"] = g.uid()
            d["source_host"] = "log-forwarder-02"
            g.records.append(d)
            dups.append(d)
    stages["credential_attack"].extend(dups)
    notes.append(f"{len(dups)} authentication records duplicated by a second log forwarder")
    net = next(x for x in stages["exfiltration"] if x["source"] == "network")
    net["outcome"] = "blocked"
    net["bytes_out"] = 0
    notes.append("firewall reports exfiltration connection blocked while endpoint reports it established")
    beacon = next(x for x in stages["execution"] if x["event_type"] == "network_connection")
    beacon["src_ip"] = "10.0.1.199"
    notes.append(f"endpoint reports {victim.device} connecting from 10.0.1.199 although the firewall maps it to {victim.ip}")
    return notes
