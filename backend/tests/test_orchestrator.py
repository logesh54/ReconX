"""Orchestrator behaviour: isolation, timeouts, cancellation, recovery, concurrency."""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager

import pytest

from reconx.modules import registry
from reconx.modules.base import ModuleResult, ModuleSpec


def wait_scan(client, scan_id: int, timeout: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        r = client.get(f"/api/scans/{scan_id}")
        assert r.status_code == 200
        last = r.json()
        if last["status"] in ("completed", "failed", "cancelled"):
            return last
        time.sleep(0.05)
    raise AssertionError(f"scan {scan_id} did not finish: {last}")


@contextmanager
def temp_module(name: str, runner, *, activity: str = "passive", timeout_s: float = 0, order: int = 90):
    spec = ModuleSpec(name=name, title=f"Test module {name}", description="test-only module",
                      activity=activity, phase=1, order=order, timeout_s=timeout_s)  # type: ignore[arg-type]
    registry.register(spec, runner)
    try:
        yield spec
    finally:
        registry.unregister(name)


def post_custom(client, modules: list[str], target: str = "example.com") -> dict:
    r = client.post("/api/scans", json={"target": target, "profile": "custom", "modules": modules})
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------------- planning
def test_plan_modules_resolution():
    plan_modules = registry.plan_modules("quick_recon", "passive")
    planned, unavailable, filtered = plan_modules
    assert [s.name for s in planned] == ["scope_check", "domain_intel", "dns_intel"]
    assert unavailable == [] and filtered == []

    planned, unavailable, filtered = registry.plan_modules("infrastructure_discovery", "passive")
    assert [s.name for s in planned] == ["scope_check", "subdomain_discovery", "cdn_detection"]
    # unregistered later-phase modules are reported unavailable; contact modules get filtered
    assert unavailable == []
    assert filtered == ["http_analysis", "security_headers", "tech_fingerprint", "waf_detection",
                        "tls_analysis", "port_service"]

    planned, unavailable, filtered = registry.plan_modules("infrastructure_discovery", "active")
    assert [s.name for s in planned] == ["scope_check", "subdomain_discovery", "http_analysis",
                                         "security_headers", "tech_fingerprint", "cdn_detection",
                                         "waf_detection", "tls_analysis", "port_service"]
    assert unavailable == [] and filtered == []

    # a registered active module is filtered out in passive mode but planned in active mode
    with temp_module("_act", lambda ctx: ModuleResult(), activity="active"):
        planned, unavailable, filtered = registry.plan_modules("custom", "passive", ["_act"])
        assert [s.name for s in planned] == ["scope_check"]
        assert filtered == ["_act"]
        planned, unavailable, filtered = registry.plan_modules("custom", "active", ["_act"])
        assert [s.name for s in planned] == ["scope_check", "_act"]
        assert filtered == []

    planned, unavailable, filtered = registry.plan_modules("custom", "passive", ["scope_check"])
    assert [s.name for s in planned] == ["scope_check"]

    with pytest.raises(ValueError):
        registry.plan_modules("does_not_exist", "passive")


# --------------------------------------------------------------------------- isolation
def test_module_failure_is_isolated(client):
    def boom(ctx):
        ctx.log("about to explode")
        raise RuntimeError("kaboom")

    with temp_module("_boom", boom):
        created = post_custom(client, ["_boom"])
        scan = wait_scan(client, created["id"])

    assert scan["status"] == "completed"  # one failing module must not fail the scan
    mods = {m["name"]: m for m in scan["modules"]}
    assert mods["scope_check"]["status"] == "completed"
    assert mods["_boom"]["status"] == "failed"
    assert "RuntimeError: kaboom" in mods["_boom"]["error"]
    assert mods["_boom"]["summary"] == "Module failed"
    assert scan["progress"]["percent"] == 100

    log = client.get(f"/api/scans/{scan['id']}/log").json()["items"]
    errors = [l for l in log if l["level"] == "ERROR" and l["module"] == "_boom"]
    assert any("kaboom" in l["message"] for l in errors)


def test_module_timeout_marks_module_failed(client):
    def slow(ctx):
        time.sleep(1.0)
        return ModuleResult(summary="too late")

    with temp_module("_slow", slow, timeout_s=0.25):
        created = post_custom(client, ["_slow"])
        t0 = time.monotonic()
        scan = wait_scan(client, created["id"])
        elapsed = time.monotonic() - t0

    assert elapsed < 0.9, "scan should not wait for the timed-out worker thread"
    assert scan["status"] == "completed"
    mods = {m["name"]: m for m in scan["modules"]}
    assert mods["_slow"]["status"] == "failed"
    assert "Timed out after 0.25s" in mods["_slow"]["error"]
    log = client.get(f"/api/scans/{scan['id']}/log").json()["items"]
    assert any("timed out" in l["message"].lower() for l in log)


def test_all_modules_failing_marks_scan_failed(client):
    original_spec = registry.get_spec("scope_check")
    original_runner = registry.get_runner("scope_check")
    assert original_spec is not None and original_runner is not None

    def failing_scope(ctx):
        raise RuntimeError("cannot validate scope")

    try:
        registry.register(original_spec, failing_scope)
        # custom with no extra modules -> only scope_check is planned, so its failure fails the scan
        r = client.post("/api/scans", json={"target": "example.com", "profile": "custom"})
        assert r.status_code == 201
        scan = wait_scan(client, r.json()["id"])
        assert scan["status"] == "failed"
        assert scan["error"] == "All modules failed"
        assert scan["modules"][0]["status"] == "failed"
    finally:
        registry.register(original_spec, original_runner)


def test_module_returning_result_counts_and_details(client):
    def ok(ctx):
        ev = ctx.record_evidence("test_payload", {"hello": "world"}, source="unit-test", note="n")
        ctx.add_finding("Example observation", severity="info", classification="observation",
                        confidence="low", evidence_id=ev)
        ctx.log("custom module did work")
        return ModuleResult(status="completed", summary="did work", counts={"evidence": 1},
                            details={"evidence_id": ev})

    with temp_module("_ok", ok):
        created = post_custom(client, ["_ok"])
        scan = wait_scan(client, created["id"])

    mod = next(m for m in scan["modules"] if m["name"] == "_ok")
    assert mod["status"] == "completed"
    assert mod["counts"] == {"evidence": 1}
    assert mod["details"]["evidence_id"] is not None
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    kinds = {e["kind"] for e in res["evidence"]}
    assert {"target_validation", "test_payload"} <= kinds
    assert res["findings"][0]["title"] == "Example observation"
    assert res["findings"][0]["classification"] == "observation"


# --------------------------------------------------------------------------- cancellation
def test_cancel_running_scan(client):
    started = threading.Event()

    def block(ctx):
        started.set()
        time.sleep(0.6)
        return ModuleResult(summary="blocker done")

    with temp_module("_block", block):
        created = post_custom(client, ["_block"])
        scan_id = created["id"]
        assert started.wait(5.0), "blocker module never started"

        r = client.post(f"/api/scans/{scan_id}/cancel")
        assert r.status_code == 200
        body = r.json()
        assert body["cancel_requested"] is True

        scan = wait_scan(client, scan_id, timeout=10.0)

    assert scan["status"] == "cancelled"
    assert scan["error"] == "Cancelled by user"
    log = " | ".join(l["message"] for l in client.get(f"/api/scans/{scan_id}/log").json()["items"])
    assert "status=cancelled" in log


def test_cancel_queued_scan_marks_modules_cancelled(app):
    from fastapi.testclient import TestClient
    from sqlalchemy import select

    from reconx.db.models import Client, Project, Scan, ScanModule, Target, User

    with TestClient(app) as c:
        sf = app.state.session_factory
        with sf() as db:
            lc = db.scalar(select(Client).where(Client.slug == "legacy-unassigned"))
            lp = db.scalar(select(Project).where(Project.client_id == lc.id, Project.slug == "legacy-unassigned"))
            lu = db.scalar(select(User).where(User.username == "legacy-import"))
            target = Target(kind="domain", value="queued.example", client_id=lc.id, project_id=lp.id)
            db.add(target)
            db.flush()
            scan = Scan(target_id=target.id, target_value="queued.example", target_kind="domain",
                        profile="quick_recon", mode="passive", status="queued",
                        client_id=lc.id, project_id=lp.id, created_by_user_id=lu.id)
            db.add(scan)
            db.flush()
            db.add(ScanModule(scan_id=scan.id, name="scope_check", title="scope", activity="passive",
                              order_index=0, status="pending", client_id=lc.id, project_id=lp.id))
            db.commit()
            scan_id = scan.id

        # Not submitted to the orchestrator: it is still queued when cancel arrives.
        result = app.state.orchestrator.request_cancel(scan_id)
        assert result == "cancelled"
        with sf() as db:
            db.expire_all()
            scan = db.get(Scan, scan_id)
            mod = db.query(ScanModule).filter_by(scan_id=scan_id).one()
            assert scan.status == "cancelled" and scan.finished_at is not None
            assert scan.cancel_requested is True
            assert mod.status == "cancelled"
            assert "cancelled before start" in (mod.summary or "").lower()


# --------------------------------------------------------------------------- recovery / concurrency
def test_startup_reconciles_interrupted_scans(app, app_env):
    from fastapi.testclient import TestClient

    from conftest import _seed_test_auth
    from reconx.db.base import make_engine, make_session_factory
    from reconx.db.migrate import upgrade
    from reconx.db.models import Client, Project, Scan, ScanModule, Target, User, utcnow
    from sqlalchemy import select

    upgrade()  # DB exists before the app starts
    engine = make_engine()
    sf = make_session_factory(engine)
    with sf() as db:
        lc = db.scalar(select(Client).where(Client.slug == "legacy-unassigned"))
        lp = db.scalar(select(Project).where(Project.client_id == lc.id, Project.slug == "legacy-unassigned"))
        lu = db.scalar(select(User).where(User.username == "legacy-import"))
        t = Target(kind="domain", value="stale.example", client_id=lc.id, project_id=lp.id)
        db.add(t)
        db.flush()
        s_queued = Scan(target_id=t.id, target_value="stale.example", target_kind="domain",
                        profile="quick_recon", mode="passive", status="queued",
                        client_id=lc.id, project_id=lp.id, created_by_user_id=lu.id)
        s_running = Scan(target_id=t.id, target_value="stale.example", target_kind="domain",
                         profile="quick_recon", mode="passive", status="running", started_at=utcnow(),
                         client_id=lc.id, project_id=lp.id, created_by_user_id=lu.id)
        db.add_all([s_queued, s_running])
        db.flush()
        db.add(ScanModule(scan_id=s_queued.id, name="scope_check", title="scope", activity="passive",
                          order_index=0, status="pending", client_id=lc.id, project_id=lp.id))
        db.add(ScanModule(scan_id=s_running.id, name="scope_check", title="scope", activity="passive",
                          order_index=0, status="running", client_id=lc.id, project_id=lp.id))
        db.commit()
        ids = (s_queued.id, s_running.id)
    engine.dispose()

    with TestClient(app) as c:
        info = _seed_test_auth(app)
        c.cookies.set(info["cookie_name"], info["cookie"])
        c.headers.update({info["csrf_header"]: info["csrf"],
                          "X-Client-Id": str(info["client_id"]),
                          "X-Project-Id": str(info["project_id"])})
        q = c.get(f"/api/scans/{ids[0]}").json()
        r = c.get(f"/api/scans/{ids[1]}").json()
    assert q["status"] == "failed" and q["error"] == "Interrupted by server restart"
    assert q["modules"][0]["status"] == "skipped"
    assert r["status"] == "failed" and r["error"] == "Interrupted by server restart"
    assert r["modules"][0]["status"] == "failed"
    assert r["finished_at"] is not None


def test_max_concurrent_scans_is_respected(app):
    from fastapi.testclient import TestClient

    from reconx.core.settings import set_settings
    from reconx.db.base import make_engine, make_session_factory
    from reconx.db.migrate import upgrade

    upgrade()
    engine = make_engine()
    try:
        sf = make_session_factory(engine)
        with sf() as db:
            set_settings(db, {"scan.max_concurrent_scans": 1})
            db.commit()
    finally:
        engine.dispose()

    state = {"active": 0, "max": 0}
    lock = threading.Lock()

    def gate(ctx):
        with lock:
            state["active"] += 1
            state["max"] = max(state["max"], state["active"])
        time.sleep(0.3)
        with lock:
            state["active"] -= 1
        return ModuleResult(summary="gate done")

    with temp_module("_gate", gate):
        with TestClient(app) as c:
            from conftest import _seed_test_auth
            info = _seed_test_auth(app)
            c.cookies.set(info["cookie_name"], info["cookie"])
            c.headers.update({info["csrf_header"]: info["csrf"],
                              "X-Client-Id": str(info["client_id"]),
                              "X-Project-Id": str(info["project_id"])})
            r1 = c.post("/api/scans", json={"target": "example.com", "profile": "custom", "modules": ["_gate"]})
            r2 = c.post("/api/scans", json={"target": "example.org", "profile": "custom", "modules": ["_gate"]})
            assert r1.status_code == 201 and r2.status_code == 201
            s1 = wait_scan(c, r1.json()["id"], timeout=15)
            s2 = wait_scan(c, r2.json()["id"], timeout=15)

    assert s1["status"] == "completed" and s2["status"] == "completed"
    assert state["max"] == 1
