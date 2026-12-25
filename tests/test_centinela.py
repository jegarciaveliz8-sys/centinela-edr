import os
import sqlite3
from unittest.mock import MagicMock, patch
import pytest
from fastapi import HTTPException

from server.correlator.engine import IOACorrelator
from server.ingest import intel
from server.rtr import router as rtr_router


def test_ioa_lsm_sync_block_and_ptrace():
    corr = IOACorrelator()
    lsm_hits = corr.evaluate("host-01", {
        "pid": 1200,
        "ppid": 1,
        "kind": 3,
        "comm": "loader",
        "path": "/dev/shm/loader",
        "process_guid": "guid-lsm",
    })
    assert any(h["rule"] == "LSM_SYNC_BLOCK" and h["severity"] == "CRITICAL" for h in lsm_hits)

    ptrace_hits = corr.evaluate("host-01", {
        "pid": 1201,
        "ppid": 1,
        "kind": 4,
        "comm": "injector",
        "dst_ip": 555,
        "process_guid": "guid-ptrace",
    })
    assert any(h["rule"] == "PTRACE_PROCESS_INJECTION" for h in ptrace_hits)


def test_ioa_webshell_to_network_chain():
    corr = IOACorrelator()
    assert corr.evaluate("host-01", {
        "pid": 2001,
        "ppid": 500,
        "kind": 1,
        "comm": "nginx",
        "path": "/bin/bash",
        "process_guid": "guid-web",
    }) == []

    hits = corr.evaluate("host-01", {
        "pid": 2002,
        "ppid": 500,
        "kind": 2,
        "comm": "bash",
        "dst_ip": "198.51.100.10",
        "dst_port": 4444,
        "process_guid": "guid-web",
    })
    assert any(h["rule"] == "WEBSHELL_SHELL_TO_NETWORK" and h["technique"] == "T1505.003" for h in hits)


def test_rtr_allowlist_and_audit(tmp_path, monkeypatch):
    test_db = str(tmp_path / "rtr_test.db")
    monkeypatch.setattr(rtr_router, "DB", test_db)
    rtr_router.init_rtr_audit()

    ok = rtr_router.dispatch_rtr(rtr_router.RTRCommand(
        operator="soc-analyst",
        host_id="host-01",
        command="ps aux",
    ), admin="soc-analyst")
    assert ok["ok"] is True
    assert ok["bin"] == "ps"

    with pytest.raises(HTTPException) as exc:
        rtr_router.dispatch_rtr(rtr_router.RTRCommand(
            operator="soc-analyst",
            host_id="host-01",
            command="rm -rf /",
        ), admin="soc-analyst")
    assert exc.value.status_code == 403

    with sqlite3.connect(test_db) as c:
        statuses = [r[0] for r in c.execute("SELECT status FROM rtr_audit ORDER BY id ASC").fetchall()]
    assert statuses == ["QUEUED", "BLOCKED"]


def test_intel_vt_v3_url_and_cache(tmp_path, monkeypatch):
    test_db = str(tmp_path / "intel_test.db")
    monkeypatch.setattr(intel, "DB", test_db)
    monkeypatch.setattr(intel, "VT_API_KEY", "dummy-key")
    intel.init_intel()

    fake_hash = "a" * 64
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"data": {"attributes": {"last_analysis_stats": {"malicious": 7}}}}

    with patch("server.ingest.intel.requests.get", return_value=mock_resp) as mock_get:
        assert intel.check_hash_reputation(fake_hash) == 7
        assert intel.check_hash_reputation(fake_hash) == 7
        assert mock_get.call_count == 1
        called_url = mock_get.call_args[0][0]
        assert called_url == f"https://www.virustotal.com/api/v3/files/{fake_hash}"


def test_yara_rules_file_present():
    assert os.path.exists("rules/centinela.yar")

def test_agent_worker_allowlist():
    from sensor_core.agent_worker import run_safe

    status_blocked, _ = run_safe("rm -rf /tmp/algo")
    assert status_blocked == "BLOCKED"

    status_ok, out = run_safe("uname -s")
    assert status_ok == "DONE"
    assert "Linux" in out

def test_rtr_poll_and_result_cycle(tmp_path, monkeypatch):
    test_db = str(tmp_path / "rtr_cycle.db")
    monkeypatch.setattr(rtr_router, "DB", test_db)
    rtr_router.init_rtr_audit()

    queued = rtr_router.dispatch_rtr(
        rtr_router.RTRCommand(operator="soc", host_id="host-02", command="id"),
        admin="soc-admin",
    )
    polled = rtr_router.poll_host_commands("host-02")
    assert len(polled["commands"]) == 1
    assert polled["commands"][0]["id"] == queued["audit_id"]

    # Una segunda consulta no debe repetir la misma orden ya despachada
    assert rtr_router.poll_host_commands("host-02")["commands"] == []

    rtr_router.submit_result(rtr_router.RTRResult(
        audit_id=queued["audit_id"],
        status="DONE",
        output="uid=0(root)",
    ))
    with sqlite3.connect(test_db) as c:
        row = c.execute(
            "SELECT status, output FROM rtr_audit WHERE id=?",
            (queued["audit_id"],),
        ).fetchone()
    assert row == ("DONE", "uid=0(root)")

def test_identity_ssh_bruteforce_and_containers(tmp_path, monkeypatch):
    from sensor_core.identity_collector import parse_ssh_lines
    from server.modules import identity_cloud as ic

    test_db = str(tmp_path / "identity_test.db")
    monkeypatch.setattr(ic, "DB", test_db)
    ic._FAILED_LOGINS.clear()
    ic.init_identity_cloud()

    sample = [
        "Failed password for invalid user root from 203.0.113.50 port 51234 ssh2",
        "Accepted publickey for jose from 198.51.100.8 port 51240 ssh2",
    ]
    parsed = parse_ssh_lines(sample)
    assert parsed == [
        {"user": "root", "src_ip": "203.0.113.50", "outcome": "failed"},
        {"user": "jose", "src_ip": "198.51.100.8", "outcome": "accepted"},
    ]

    last_res = {}
    for _ in range(5):
        last_res = ic.ingest_auth(
            ic.AuthEvent(host_id="host-01", user="root", src_ip="203.0.113.50", outcome="failed"),
            _admin="soc-admin",
        )
    assert "T1110.001" in last_res["alert"]

    saved = ic.sync_containers(
        ic.ContainerBatch(
            host_id="host-01",
            containers=[{"id": "abc123def456", "name": "api", "image": "python:3.12", "cgroup_id": "docker-abc.scope"}],
        ),
        _admin="soc-admin",
    )
    assert saved == {"ok": True, "saved": 1}
