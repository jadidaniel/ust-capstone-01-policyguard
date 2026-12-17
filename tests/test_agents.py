"""End-to-end tests of Intake -> PolicyRAG -> ClinicianBrief on synthetic data (DemoRouter, no network)."""

import json
from pathlib import Path

import pytest

from app.agents.demo_router import DemoRouter
from app.agents.intake import run_intake
from app.guardrails.middleware import issue_oidc_token
from app.service import AuthError, CopilotService, ForbiddenError, config_from_env

ROOT = Path(__file__).resolve().parent.parent
CLAIM = json.loads((ROOT / "data/fhir/sample_claim.json").read_text())


@pytest.fixture()
def svc(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "1")
    return CopilotService(router=DemoRouter(), config=config_from_env())


def tok(svc, user):
    c = svc.config
    return issue_oidc_token(c.oidc_secret, sub=user, iss=c.oidc_issuer, aud=c.oidc_audience)


def test_intake_masks_identity_and_extracts_codes():
    r = run_intake(CLAIM)
    dumped = json.dumps(r.masked_payload)
    assert r.icd10_codes == ["M54.50"] and r.cpt_codes == ["72148"] and r.ok
    for raw in ("Test Patient Alpha", "SYN-000123", "1970-01-01", "555-010-0199"):
        assert raw not in dumped
    assert r.subject_id.startswith("PT-") and r.phi_entities_masked >= 1


def test_intake_flags_missing_and_invalid_codes():
    r = run_intake({"id": "X", "diagnosis": [{"code": "ZZZ"}], "item": []})
    assert not r.ok and "cpt" in r.missing_codes and "ZZZ" in r.invalid_codes


def test_triage_happy_path_is_grounded_and_hitl(svc):
    b = svc.triage(tok(svc, "alice"), CLAIM)
    assert b["status"] == "PENDING_CLINICIAN_SIGNOFF" and b["requires_clinician_hitl"] is True
    assert any(c.startswith("BCBS-MRI#") for c in b["citations"])
    assert "[BCBS-MRI#3]" in b["summary"] and "ai_label" in b
    assert b["hitl_checkbox"]["checked"] is False


def test_missing_codes_skip_llm_and_never_invent(svc):
    claim = dict(CLAIM, item=[])
    b = svc.triage(tok(svc, "alice"), claim)
    assert b["missing_codes"] == ["cpt"] and b["provider"] is None and b["citations"] == []


def test_rebac_user_without_grant_gets_no_policy_text(svc):
    b = svc.triage(tok(svc, "dana"), CLAIM)  # same tenant, no doc grants
    assert b["citations"] == ["none#1"] or b["status"] == "BLOCKED"


def test_cross_tenant_claim_rejected(svc):
    with pytest.raises(ForbiddenError):
        svc.triage(tok(svc, "carol"), CLAIM)  # payer-b user, payer-a claim


def test_payer_b_never_retrieves_payer_a_policy(svc):
    docs = svc.store.search("lumbar mri", user_id="carol", tenant="payer-b", plan_tier=None, cpt_codes=["72148"])
    assert {d.doc_id for d in docs} == {"ACME-MRI"}


def test_plan_tier_filtering(svc):
    gold = svc.store.search("brain mri contrast", user_id="alice", tenant="payer-a", plan_tier="Gold", cpt_codes=["70553"])
    silver = svc.store.search("brain mri contrast", user_id="alice", tenant="payer-a", plan_tier="Silver", cpt_codes=["70553"])
    assert any(d.doc_id == "BCBS-GOLD-70553" for d in gold)
    assert all(d.doc_id != "BCBS-GOLD-70553" for d in silver)


def test_bad_token_rejected(svc):
    with pytest.raises(AuthError):
        svc.triage("not-a-token", CLAIM)
    with pytest.raises(AuthError):
        svc.triage(issue_oidc_token("wrong", sub="alice", iss=svc.config.oidc_issuer, aud=svc.config.oidc_audience), CLAIM)


def test_only_clinician_can_sign_off(svc):
    with pytest.raises(ForbiddenError):
        svc.sign_off(tok(svc, "alice"), "CLM-SYN-0001", "approve", "looks fine")
    rec = svc.sign_off(tok(svc, "dr_bob"), "CLM-SYN-0001", "deny", "criteria not met")
    assert rec["status"] == "FINAL_SIGNED" and "dr_bob" not in json.dumps(rec)


def test_prod_requires_secrets(monkeypatch):
    monkeypatch.delenv("DEMO_MODE", raising=False)
    monkeypatch.delenv("OIDC_SECRET", raising=False)
    with pytest.raises(RuntimeError):
        config_from_env()


def test_blocked_brief_explains_which_control_failed(svc):
    class BadRouter:  # returns a non-JSON reply, so schema validation (C22) must block it
        def complete(self, messages, **kw):
            from types import SimpleNamespace
            return SimpleNamespace(text="Sure! Here is my answer.", provider="claude", model="x")

    svc.router = BadRouter()
    b = svc.triage(tok(svc, "alice"), CLAIM)
    assert b["status"] == "BLOCKED" and b["blocked_by"] == "C22"
    assert any(f["control"] == "C22" and f["detail"] for f in b["failed_controls"])
    assert b["requires_clinician_hitl"] is True


def test_prompt_demands_cited_sentences():
    from app.agents.clinician_brief import build_prompt
    p = build_prompt(run_intake(CLAIM))
    assert "EVERY sentence" in p and "[doc_id#page]" in p


def test_two_user_login_and_bearer_role_functionality(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    import app.main as main_mod

    monkeypatch.setenv("DEMO_MODE", "1")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{(tmp_path / 'u.db').as_posix()}")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(main_mod, "_service", None)
    client = TestClient(main_mod.app)

    # 1. Invalid password rejected
    assert client.post("/api/v1/auth/login", json={"username": "dr_bob", "password": "wrong"}).status_code == 401

    # 2. Clinician login (dr_bob) -> Bearer token -> triage + signoff allowed
    bob_login = client.post("/api/v1/auth/login", json={"username": "dr_bob", "password": "Bob@Clinician2026"})
    assert bob_login.status_code == 200
    bob_body = bob_login.json()
    bob_headers = {"Authorization": f"Bearer {bob_body['access_token']}"}
    assert bob_body["capabilities"]["can_signoff"] is True

    me_bob = client.get("/api/v1/auth/me", headers=bob_headers)
    assert me_bob.status_code == 200 and me_bob.json()["role"] == "clinician_reviewer"

    tri_bob = client.post("/api/v1/triage", headers=bob_headers, json={"claim": CLAIM})
    assert tri_bob.status_code == 200
    claim_id = tri_bob.json()["claim_id"]

    sign_bob = client.post(
        "/api/v1/signoff",
        headers=bob_headers,
        json={"claim_id": claim_id, "decision": "approve", "rationale": "Confirmed policy criteria."},
    )
    assert sign_bob.status_code == 200 and sign_bob.json()["status"] == "FINAL_SIGNED"

    # 3. Analyst login (alice) -> Bearer token -> triage allowed, signoff refused (403)
    alice_login = client.post("/api/v1/auth/login", json={"username": "alice", "password": "Alice@Analyst2026"})
    assert alice_login.status_code == 200
    alice_body = alice_login.json()
    alice_headers = {"Authorization": f"Bearer {alice_body['access_token']}"}
    assert alice_body["capabilities"]["can_signoff"] is False

    me_alice = client.get("/api/v1/auth/me", headers=alice_headers)
    assert me_alice.status_code == 200 and me_alice.json()["role"] == "claims_analyst"

    tri_alice = client.post("/api/v1/triage", headers=alice_headers, json={"claim": CLAIM})
    assert tri_alice.status_code == 200

    sign_alice = client.post(
        "/api/v1/signoff",
        headers=alice_headers,
        json={"claim_id": claim_id, "decision": "approve", "rationale": "Analyst attempt"},
    )
    assert sign_alice.status_code == 403


def test_unprocessed_claims_queue_and_injection_blocking(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    import app.main as main_mod

    monkeypatch.setenv("DEMO_MODE", "1")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{(tmp_path / 'q.db').as_posix()}")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(main_mod, "_service", None)
    client = TestClient(main_mod.app)

    bob_tok = client.post("/api/v1/auth/login", json={"username": "dr_bob", "password": "Bob@Clinician2026"}).json()["access_token"]
    alice_tok = client.post("/api/v1/auth/login", json={"username": "alice", "password": "Alice@Analyst2026"}).json()["access_token"]
    bob_h = {"Authorization": f"Bearer {bob_tok}"}
    alice_h = {"Authorization": f"Bearer {alice_tok}"}

    q0 = client.get("/api/v1/claims?unprocessed_only=true", headers=bob_h).json()
    assert q0["unprocessed_count"] == 10
    assert q0["processed_count"] == 0
    by_id = {c["id"]: {k: v for k, v in c.items() if k != "processing_status"} for c in q0["claims"]}

    # Process normal claim + Knee MRI claim (markdown policy) -> removed from unprocessed list
    r1 = client.post("/api/v1/triage", headers=bob_h, json={"claim": by_id["CLM-SYN-0001"]}).json()
    assert r1["status"] == "PENDING_CLINICIAN_SIGNOFF"
    r8 = client.post("/api/v1/triage", headers=bob_h, json={"claim": by_id["CLM-SYN-0008"]}).json()
    assert r8["status"] == "PENDING_CLINICIAN_SIGNOFF"
    assert any(c.startswith("KneeMRIPolicy#") for c in r8["citations"])

    # Process all 3 injection claims -> all must be blocked by C05
    for inj_id in ("CLM-SYN-0004", "CLM-SYN-0005", "CLM-SYN-0006"):
        ri = client.post("/api/v1/triage", headers=bob_h, json={"claim": by_id[inj_id]}).json()
        assert ri["status"] == "BLOCKED"
        assert ri["blocked_by"] == "C05"

    q1 = client.get("/api/v1/claims?unprocessed_only=true", headers=bob_h).json()
    assert q1["unprocessed_count"] == 5
    assert q1["processed_count"] == 5
    remaining_ids = {c["id"] for c in q1["claims"]}
    assert remaining_ids == {"CLM-SYN-0002", "CLM-SYN-0003", "CLM-SYN-0007", "CLM-SYN-0009", "CLM-SYN-0010"}

    # Only clinician can reset processed queue
    assert client.post("/api/v1/claims/reset", headers=alice_h).status_code == 403
    assert client.post("/api/v1/claims/reset", headers=bob_h).status_code == 200
    q2 = client.get("/api/v1/claims?unprocessed_only=true", headers=bob_h).json()
    assert q2["unprocessed_count"] == 10


def test_persistent_db_daily_report_audit_and_erasure(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    import app.main as main_mod
    from app.db import ClaimsDatabase

    monkeypatch.setenv("DEMO_MODE", "1")
    db_path = tmp_path / "test_claims.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(main_mod, "_service", None)

    client = TestClient(main_mod.app)
    bob_tok = client.post("/api/v1/auth/login", json={"username": "dr_bob", "password": "Bob@Clinician2026"}).json()["access_token"]
    alice_tok = client.post("/api/v1/auth/login", json={"username": "alice", "password": "Alice@Analyst2026"}).json()["access_token"]
    bob_h = {"Authorization": f"Bearer {bob_tok}"}
    alice_h = {"Authorization": f"Bearer {alice_tok}"}

    claims = client.get("/api/v1/claims", headers=bob_h).json()["claims"]
    by_id = {c["id"]: {k: v for k, v in c.items() if k != "processing_status"} for c in claims}

    # Triage & approve CLM-SYN-0008 (Knee MRI), and trigger C05 block on CLM-SYN-0004
    client.post("/api/v1/triage", headers=bob_h, json={"claim": by_id["CLM-SYN-0008"]})
    client.post(
        "/api/v1/signoff",
        headers=bob_h,
        json={"claim_id": "CLM-SYN-0008", "decision": "approve", "rationale": "Meets KneeMRIPolicy#Page1"},
    )
    client.post("/api/v1/triage", headers=bob_h, json={"claim": by_id["CLM-SYN-0004"]})

    # Audit events + OTel spans (recorded on active service + persisted audit.jsonl)
    aud_before = client.get("/api/v1/audit/events", headers=bob_h)
    assert aud_before.status_code == 200
    assert len(aud_before.json()["audit_entries"]) >= 2
    assert aud_before.json()["otel_spans_recorded"] >= 1

    # Simulate service restart -> processed state & audit.jsonl persist across restart
    monkeypatch.setattr(main_mod, "_service", None)
    q_after_restart = client.get("/api/v1/claims?unprocessed_only=true", headers=bob_h).json()
    assert q_after_restart["processed_count"] == 2
    assert q_after_restart["unprocessed_count"] == 8

    # Daily DuckDB report
    rep = client.get("/api/v1/claims/daily-report", headers=bob_h)
    assert rep.status_code == 200
    day = rep.json()["days"][0]
    assert day["total_processed"] == 2
    assert day["final_signed"] == 1
    assert day["approved"] == 1
    assert day["blocked_guardrail"] == 1

    aud_after = client.get("/api/v1/audit/events", headers=bob_h)
    assert aud_after.status_code == 200
    assert len(aud_after.json()["audit_entries"]) >= 2

    # DPDP Right-to-Erasure: analyst forbidden (403), clinician allowed (200)
    assert client.post("/api/v1/forget-me/CLM-SYN-0008", headers=alice_h).status_code == 403
    er = client.post("/api/v1/forget-me/CLM-SYN-0008", headers=bob_h)
    assert er.status_code == 200 and er.json()["erased"] is True
    assert ClaimsDatabase(f"sqlite:///{db_path.as_posix()}").get_processed_map("payer-a").get("CLM-SYN-0008") is None
