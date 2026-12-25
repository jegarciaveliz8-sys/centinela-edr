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

def test_all_enterprise_layers(tmp_path, monkeypatch):
    from agents_cross.macos_es_adapter import normalize_es_event
    from agents_cross.windows_etw_adapter import normalize_etw_event
    from server.correlator import anomaly, exclusions, incidents, soc_ops
    from server.ingest import custom_iocs, stix_export
    from server.modules import dlp_scan, fim, policies
    from server.rtr import approvals
    from server.tenant import resolve_tenant

    tdb = str(tmp_path / "enterprise.db")
    for mod, fn in (
        (exclusions, "init_exclusions"),
        (custom_iocs, "init_custom_iocs"),
        (incidents, "init_incidents"),
        (anomaly, "init_anomaly"),
        (approvals, "init_approvals"),
        (policies, "init_policies"),
        (fim, "init_fim"),
        (soc_ops, "init_soc_ops"),
    ):
        monkeypatch.setattr(mod, "DB", tdb)
        getattr(mod, fn)()
    monkeypatch.setattr(stix_export, "DB", tdb)

    assert resolve_tenant("CN=acme:host-01,O=Centinela") == "acme"
    assert resolve_tenant("CN=host-agent-01") == "default"

    exclusions.add_exclusion(
        exclusions.ExclusionReq(kind="path_prefix", value="/opt/admin/", reason="Herramienta interna"),
        _admin="admin",
        tenant_id="acme",
    )
    assert exclusions.is_excluded("acme", "ANY", path="/opt/admin/tool") is True
    assert exclusions.is_excluded("acme", "ANY", path="/dev/shm/evil") is False

    h = "b" * 64
    custom_iocs.upsert_ioc(
        custom_iocs.CustomIOCReq(ioc_type="sha256", value=h, action="prevent", severity="CRITICAL", ttl_hours=24),
        _admin="admin",
        tenant_id="acme",
    )
    assert custom_iocs.match_custom_ioc("acme", "sha256", h)["action"] == "prevent"
    bundle = stix_export.export_stix_bundle(_admin="admin", tenant_id="acme")
    assert bundle["type"] == "bundle" and len(bundle["objects"]) == 1

    inc1 = incidents.attach_alert_to_incident("acme", "host-01", "T1620", "HIGH")
    inc2 = incidents.attach_alert_to_incident("acme", "host-01", "T1071", "CRITICAL")
    assert inc1 == inc2

    s1 = anomaly.shadow_rarity_score("acme", "curl", "/usr/bin/curl")
    s2 = anomaly.shadow_rarity_score("acme", "curl", "/usr/bin/curl")
    assert s2 < s1

    dlp = dlp_scan.scan_text_secrets(dlp_scan.TextScanReq(content="AKIA1234567890ABCDEF"), _admin="admin")
    assert dlp["count"] == 1 and dlp["findings"][0]["secret_type"] == "AWS_ACCESS_KEY"

    req = approvals.request_sensitive_action(
        approvals.ApprovalReq(host_id="host-01", action="unisolate", requester_id="analyst-1"),
        _admin="admin",
        tenant_id="acme",
    )
    with pytest.raises(HTTPException) as exc:
        approvals.decide_sensitive_action(
            req["request_id"],
            approvals.DecisionReq(approver_id="analyst-1", approve=True),
            _admin="admin",
            tenant_id="acme",
        )
    assert exc.value.status_code == 403
    ok_dec = approvals.decide_sensitive_action(
        req["request_id"],
        approvals.DecisionReq(approver_id="analyst-2", approve=True),
        _admin="admin",
        tenant_id="acme",
    )
    assert ok_dec["status"] == "APPROVED"

    policies.upsert_policy(
        policies.PolicyReq(host_group="prod-db", mode="aggressive", auto_quarantine=True),
        _admin="admin",
        tenant_id="acme",
    )
    assert policies.get_policy("prod-db", _admin="admin", tenant_id="acme")["mode"] == "aggressive"

    assert fim.check_file_integrity(fim.FIMSample(host_id="host-01", path="/etc/hosts", sha256="1" * 64), _admin="admin", tenant_id="acme")["status"] == "BASELINE_CREATED"
    assert fim.check_file_integrity(fim.FIMSample(host_id="host-01", path="/etc/hosts", sha256="2" * 64), _admin="admin", tenant_id="acme")["drift"] is True

    soc_ops.mark_sla(10, "open", _admin="admin", tenant_id="acme")
    soc_ops.mark_sla(10, "ack", _admin="admin", tenant_id="acme")
    sla = soc_ops.mark_sla(10, "contained", _admin="admin", tenant_id="acme")
    assert sla["mtta_sec"] is not None and sla["mttc_sec"] is not None

    win_ev = normalize_etw_event("win-01", {"ProcessId": 400, "ParentProcessId": 100, "ImageFileName": r"C:\Windows\System32\cmd.exe"})
    mac_ev = normalize_es_event("mac-01", {"pid": 500, "ppid": 1, "executable_path": "/bin/zsh"})
    assert win_ev["comm"] == "cmd.exe" and mac_ev["comm"] == "zsh"

def test_windows_sysmon_and_macos_eslogger_readers():
    from agents_cross.macos_es_reader import parse_eslogger_line
    from agents_cross.windows_sysmon_reader import parse_sysmon_xml

    sample_xml = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>1</EventID></System>
      <EventData>
        <Data Name="ProcessId">4242</Data>
        <Data Name="ParentProcessId">1000</Data>
        <Data Name="Image">C:\\Windows\\System32\\powershell.exe</Data>
        <Data Name="Hashes">SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</Data>
      </EventData>
    </Event>
    """
    win_events = parse_sysmon_xml(sample_xml, host_id="win-01")
    assert len(win_events) == 1
    assert win_events[0]["comm"] == "powershell.exe"
    assert win_events[0]["sha256"] == "a" * 64

    mac_line = '{"process":{"ppid":1,"cdhash":"deadbeef","executable":{"path":"/usr/bin/curl"},"audit_token":{"pid":777,"euid":501}}}'
    mac_ev = parse_eslogger_line(mac_line, host_id="mac-01")
    assert mac_ev is not None
    assert mac_ev["pid"] == 777
    assert mac_ev["comm"] == "curl"
