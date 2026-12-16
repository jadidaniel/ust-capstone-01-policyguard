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
