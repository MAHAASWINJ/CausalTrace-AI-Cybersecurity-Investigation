from __future__ import annotations

import io
import json

from app.services.preprocessing_service import RecordRejected, normalize_record, parse_timestamp
from tests.conftest import run_jobs

CSV = (
    "event_id,timestamp,event_type,user,src_ip,device,outcome,source\n"
    "a1,2026-11-03T10:00:00Z,4625,CORP\\Alice,10.0.0.5,WS-01.corp.local,failure,auth\n"
    "a2,2026-11-03T10:00:05Z,failed_login,alice@corp.example,10.0.0.5,ws-01,failure,auth\n"
    "a3,2026-11-03 10:00:30,login,alice,10.0.0.5,ws-01,success,auth\n"
    "a4,,process_start,alice,,ws-01,success,endpoint\n"
    "a5,2026-11-03T10:01:00Z,,,,,,\n"
    "a6,2026-11-03T10:00:05Z,failed_login,alice@corp.example,10.0.0.5,ws-01,failure,auth\n"
)


def _upload(client, headers, name, content, ctype="text/csv"):
    return client.post("/api/v1/datasets/upload", headers=headers,
                       files={"file": (name, io.BytesIO(content), ctype)}, data={"name": name})


def test_normalization_and_timestamp_quality():
    f = normalize_record({"time": "2026-11-03 10:22", "type": "4625", "account": "CORP\\Alice", "ip": "10.0.0.5:5555"}, 1).fields
    assert f["event_type"] == "login_failure"
    assert f["user_name"] == "alice"
    assert f["src_ip"] == "10.0.0.5"
    assert f["timestamp_quality"] == "coarse"
    assert parse_timestamp("2026-11-03T10:00:00+02:00")[0].hour == 8
    assert parse_timestamp("2026-11-03T10:00:00")[1] == "assumed_utc"
    assert parse_timestamp("1762164000")[1] == "exact"
    assert parse_timestamp("2099-01-01T00:00:00Z")[1] == "skewed"
    assert parse_timestamp(None)[1] == "missing"


def test_record_without_entities_rejected():
    try:
        normalize_record({"event_type": "login_success"}, 7)
    except RecordRejected as exc:
        assert "row 7" in str(exc)
    else:
        raise AssertionError("expected rejection")


def test_csv_upload_validation_duplicates_and_entities(client, analyst):
    r = _upload(client, analyst, "auth.csv", CSV.encode())
    assert r.status_code == 201, r.text
    body = r.json()
    rep, ds = body["report"], body["dataset"]
    assert rep["accepted"] == 5 and rep["rejected"] == 1
    assert rep["duplicates"] == 1  # a6 duplicates a2 semantically
    assert rep["timestamp_quality"].get("missing") == 1
    events = client.get(f"/api/v1/events?dataset_id={ds['id']}&sort=id&order=asc", headers=analyst).json()["items"]
    assert [e["event_uid"] for e in events] == ["a1", "a2", "a3", "a4", "a6"]
    assert {e["user"] for e in events} == {"alice"}
    assert events[0]["device"] == "ws-01"
    dup = next(e for e in events if e["event_uid"] == "a6")
    assert dup["is_duplicate"] and dup["duplicate_of"] == events[1]["id"]
    detail = client.get(f"/api/v1/events/{events[0]['id']}", headers=analyst).json()
    assert detail["provenance"]["original"]["user"] == "CORP\\Alice"
    users = [x for x in detail["entities"] if x["type"] == "user"]
    assert users and users[0]["raw_value"] == "CORP\\Alice" and users[0]["match_confidence"] < 1.0


def test_json_and_jsonl_upload(client, analyst):
    recs = [{"timestamp": "2026-11-03T11:00:00Z", "event_type": "network_connection", "src_ip": "10.0.0.9",
             "dst_ip": "203.0.113.7", "dst_port": 4444, "bytes_out": 90_000_000, "device": "srv-1"}]
    r = _upload(client, analyst, "net.json", json.dumps({"events": recs}).encode(), "application/json")
    assert r.status_code == 201 and r.json()["report"]["accepted"] == 1
    ev = client.get(f"/api/v1/events?dataset_id={r.json()['dataset']['id']}", headers=analyst).json()["items"][0]
    assert ev["severity"] == "high"  # >= 50 MB outbound classified high by rule
    r = _upload(client, analyst, "net.jsonl", (json.dumps(recs[0]) + "\n" + json.dumps(recs[0])).encode())
    assert r.status_code == 201 and r.json()["report"]["duplicates"] == 1


def test_invalid_files_rejected(client, analyst):
    assert _upload(client, analyst, "malware.exe", b"MZ\x90\x00").status_code == 422
    assert _upload(client, analyst, "bin.csv", b"a,b\n\x00\x01").status_code == 422
    assert _upload(client, analyst, "bad.json", b"{not json").status_code == 422
    assert _upload(client, analyst, "empty.csv", b"timestamp,event_type\n").status_code == 422
    assert _upload(client, analyst, "latin1.csv", "user\nJos\xe9".encode("latin-1")).status_code == 422


def test_upload_size_limit(client, analyst, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "max_upload_mb", 1)
    big = b"timestamp,event_type,user\n" + b"2026-11-03T10:00:00Z,login_success,a\n" * 40000
    assert _upload(client, analyst, "big.csv", big).status_code == 413


def test_event_search_filter_sort_paginate(client, analyst):
    ds = client.post("/api/v1/datasets/generate", headers=analyst, json={"scenario": "suspicious_auth", "seed": 3}).json()
    did = ds["dataset"]["id"]
    total = ds["report"]["accepted"]
    p1 = client.get(f"/api/v1/events?dataset_id={did}&page=1&page_size=25", headers=analyst).json()
    p2 = client.get(f"/api/v1/events?dataset_id={did}&page=2&page_size=25", headers=analyst).json()
    assert p1["total"] == total and len(p1["items"]) == 25
    assert not {e["id"] for e in p1["items"]} & {e["id"] for e in p2["items"]}
    fails = client.get(f"/api/v1/events?dataset_id={did}&event_type=login_failure&ip=203.0.113.45", headers=analyst).json()
    assert fails["total"] >= 25 and all(e["event_type"] == "login_failure" for e in fails["items"])
    asc = client.get(f"/api/v1/events?dataset_id={did}&sort=timestamp&order=asc&page_size=50", headers=analyst).json()["items"]
    ts = [e["timestamp"] for e in asc]
    assert ts == sorted(ts)
    # injection-looking search terms are handled as literal text
    r = client.get(f"/api/v1/events?dataset_id={did}&q=' OR 1=1 --", headers=analyst)
    assert r.status_code == 200 and r.json()["total"] == 0
    r = client.get(f"/api/v1/events?dataset_id={did}&q=%25", headers=analyst)
    assert r.status_code == 200 and r.json()["total"] == 0
    facets = client.get(f"/api/v1/events/facets?dataset_id={did}", headers=analyst).json()
    assert sum(facets["event_type"].values()) == total


def test_background_upload_reports_progress_and_report(client, analyst):
    rows = ["timestamp,event_type,user,src_ip,device"] + [
        f"2026-11-0{1 + i % 3}T10:{i % 60:02d}:00Z,login_success,user{i % 7},10.0.0.{i % 200},ws-{i % 5}" for i in range(450)
    ]
    r = client.post("/api/v1/datasets/upload", headers=analyst,
                    files={"file": ("bg.csv", io.BytesIO("\n".join(rows).encode()), "text/csv")},
                    data={"name": "bg", "background": "true"})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["dataset"]["status"] == "processing" and body["job_id"]
    waiting = client.get(f"/api/v1/datasets/jobs/{body['job_id']}", headers=analyst).json()
    assert waiting["status"] == "queued" and waiting["progress"] == {"phase": "queued", "done": 0, "total": 450}
    assert run_jobs() == 1
    job = client.get(f"/api/v1/datasets/jobs/{body['job_id']}", headers=analyst).json()
    assert job["status"] == "completed", job
    assert job["report"]["accepted"] == 450 and job["dataset"]["record_count"] == 450
    assert job["dataset"]["status"] == "completed"
    assert client.get("/api/v1/datasets/jobs/999999", headers=analyst).status_code == 404
