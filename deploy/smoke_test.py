"""Check a running CausalTrace stack from the outside (standard library only).

    python deploy/smoke_test.py http://localhost:8080

Registers a throw-away analyst and runs the main workflow with background jobs. The API of the Compose stack does
not run jobs itself, so this only succeeds if the separate worker takes them from the queue.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
import uuid

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080").rstrip("/") + "/api/v1"
TOKEN: str | None = None


def call(method: str, path: str, body: object = None, *, raw: bytes | None = None, ctype: str = "application/json"):
    data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": ctype} | ({"Authorization": f"Bearer {TOKEN}"} if TOKEN else {})
    try:
        with urllib.request.urlopen(urllib.request.Request(BASE + path, data, headers, method=method), timeout=120) as r:
            return json.load(r)
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"FAILED {method} {path}: {exc.code} {exc.read().decode(errors='replace')[:500]}") from exc


def wait(path: str, limit: float = 180) -> dict:
    end = time.time() + limit
    while time.time() < end:
        job = call("GET", path)
        if job["status"] == "completed":
            return job
        if job["status"] == "failed":
            raise SystemExit(f"FAILED job {path}: {job}")
        time.sleep(1)
    raise SystemExit(f"FAILED {path} not finished after {limit} s: is a worker running?")


def generate(scenario: str, seed: int) -> int:
    """Upload generated events through the form, processed in the background."""
    boundary = uuid.uuid4().hex
    rows = ["timestamp,event_type,user,src_ip,device,outcome"]
    for day in range(1, 4):
        for hour in range(8, 18):
            rows += [f"2026-06-0{day}T{hour:02d}:{u:02d}:00Z,login_success,user{u},10.0.0.{u + 1},WS-{u:03d},success" for u in range(20)]
    if scenario == "attack":
        rows += [f"2026-06-03T02:{m:02d}:00Z,login_failure,user3,203.0.113.45,VPN-01,failure" for m in range(25)]
        rows += ["2026-06-03T02:30:00Z,login_success,user3,203.0.113.45,VPN-01,success"]
    body = b"".join(
        [f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
         for k, v in (("name", f"smoke-{scenario}-{seed}"), ("background", "true"))]
        + [f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{scenario}.csv"\r\n'
           "Content-Type: text/csv\r\n\r\n".encode(), "\n".join(rows).encode(), f"\r\n--{boundary}--\r\n".encode()])
    job = call("POST", "/datasets/upload", raw=body, ctype=f"multipart/form-data; boundary={boundary}")
    wait(f"/datasets/jobs/{job['job_id']}")
    return job["dataset"]["id"]


def main() -> None:
    global TOKEN
    email, password = f"smoke-{uuid.uuid4().hex[:8]}@example.org", "Smoke-" + uuid.uuid4().hex
    call("POST", "/auth/register", {"email": email, "password": password, "full_name": "Smoke test"})
    TOKEN = call("POST", "/auth/login", {"email": email, "password": password})["access_token"]
    seed = int(time.time())
    normal, attack = generate("normal", seed), generate("attack", seed)
    print("ok  uploads were ingested by a worker")
    call("POST", "/anomaly/train", {"dataset_ids": [normal]})
    job = call("POST", "/anomaly/detect", {"dataset_id": attack, "background": True})
    wait(f"/anomaly/jobs/{job['job_id']}")
    top = call("GET", f"/anomaly/results?dataset_id={attack}&page_size=30")["items"]
    assert top and any(e.get("src_ip") == "203.0.113.45" for e in top), "the attack was not among the top anomalies"
    print(f"ok  detection ran in a worker and found the attack ({len(top)} results)")
    inv = call("POST", "/investigations", {"title": "Smoke test", "priority": "low", "event_ids": [e["id"] for e in top]})
    call("POST", f"/investigations/{inv['id']}/reconstruct", {"background": True})
    end = time.time() + 120
    while not (hyps := call("GET", f"/investigations/{inv['id']}/hypotheses")):
        assert time.time() < end, "no hypotheses after 120 s"
        time.sleep(1)
    assert not hyps[0]["is_benign_explanation"], hyps[0]["title"]
    print(f"ok  reconstruction ran in a worker; best explanation: {hyps[0]['title']}")
    call("POST", "/knowledge/seed")
    status = call("GET", "/rag/status")
    answer = call("POST", "/rag/query", {"question": "Was anybody trying out passwords?", "investigation_id": inv["id"]})
    assert answer["answer"] and answer["citations"], answer
    print(f"ok  question answered; embedding model {status['embedding']['model']}")
    if "--expect-semantic" in sys.argv:
        assert not status["embedding"]["model"].startswith("hashing"), "the semantic model is missing"


if __name__ == "__main__":
    main()
