"""
Clinician HITL Dashboard & 24-Control Guardrail Inspector (Streamlit).
"""

from __future__ import annotations

import json
import os
from typing import Any

import duckdb
import httpx
import pandas as pd
import streamlit as st

API_BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")

st.set_page_config(
    page_title="UST HealthProof — Prior-Auth Triage Copilot",
    page_icon="🏥",
    layout="wide",
)


def _api(method: str, path: str, token: str | None = None, **kwargs: Any) -> dict[str, Any]:
    headers = kwargs.pop("headers", {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with httpx.Client(timeout=30.0) as client:
        resp = client.request(method, f"{API_BASE_URL}{path}", headers=headers, **kwargs)
        resp.raise_for_status()
        return resp.json()


def _ensure_token(user_id: str, role: str, tiers: list[str]) -> str:
    cache_key = f"{user_id}:{role}:{','.join(tiers)}"
    if st.session_state.get("auth_cache_key") != cache_key:
        data = _api(
            "POST",
            "/api/v1/auth/token",
            json={"user_id": user_id, "role": role, "allowed_plan_tiers": tiers},
        )
        st.session_state["auth_token"] = data["access_token"]
        st.session_state["auth_cache_key"] = cache_key
    return st.session_state["auth_token"]


st.title("🏥 UST HealthProof — Healthcare Claims & Prior-Auth Copilot")
st.caption(
    "Claude Sonnet 4.5 + Local Ollama (llama3.1:8b) Fallback | 6-Layer, 24-Control Guardrails | Mandatory Clinician HITL"
)

# Sidebar — OIDC Identity & Circuit Breaker Controls
with st.sidebar:
    st.header("🔐 OIDC Identity & Gateway")
    persona = st.selectbox(
        "Active Persona (OBO / ReBAC)",
        [
            "dr.meera (Clinician — Gold & Silver)",
            "rev.arjun (Reviewer — Silver Only)",
        ],
    )
    if persona.startswith("dr.meera"):
        user_id, role, tiers = "dr.meera", "clinician", ["Gold", "Silver"]
    else:
        user_id, role, tiers = "rev.arjun", "reviewer", ["Silver"]

    try:
        health = _api("GET", "/healthz")
        token = _ensure_token(user_id, role, tiers)
        st.success(f"Backend Online | Policies Indexed: {health['policies_indexed']}")
    except Exception as exc:  # noqa: BLE001
        st.error(f"FastAPI backend unreachable at {API_BASE_URL}: {exc}")
        st.stop()

    st.divider()
    st.subheader("⚡ L1 Circuit Breaker")
    force_fallback = st.toggle("Force Local Ollama Fallback", value=False)
    col_cb1, col_cb2 = st.columns(2)
    with col_cb1:
        if st.button("Trip Breaker"):
            _api("POST", "/api/v1/circuit-breaker/simulate?trip=true", token=token)
            st.rerun()
    with col_cb2:
        if st.button("Reset Breaker"):
            _api("POST", "/api/v1/circuit-breaker/simulate?trip=false", token=token)
            st.rerun()
    st.json(health["circuit_breaker"])

tab_triage, tab_guardrails, tab_siem = st.tabs(
    ["🩺 Prior-Auth Triage & HITL", "🛡️ 24 Guardrails & Red-Team Gate", "📜 SIEM Audit, DuckDB & Erasure"]
)

with tab_triage:
    claims_resp = _api("GET", "/api/v1/claims", token=token)
    claims = claims_resp.get("claims", [])
    claim_map = {c["claim_id"]: c for c in claims}

    col_left, col_right = st.columns([1, 1.4])
    with col_left:
        st.subheader("1. Select Synthetic Claim")
        selected_id = st.selectbox(
            "Authorized Claims (ReBAC filtered)",
            options=list(claim_map.keys()),
            format_func=lambda cid: f"{cid} | {claim_map[cid]['plan_tier']} | CPT {claim_map[cid]['cpt_codes']} | {claim_map[cid]['urgency'].upper()}",
        )
        selected_claim = claim_map[selected_id]
        st.json(selected_claim)

        if st.button("🚀 Run 6-Layer Guarded Triage", type="primary", use_container_width=True):
            try:
                triage_res = _api(
                    "POST",
                    f"/api/v1/triage?claim_id={selected_id}&force_fallback={str(force_fallback).lower()}",
                    token=token,
                )
                st.session_state["last_triage"] = triage_res
            except httpx.HTTPStatusError as err:
                st.error(f"Blocked by Gateway/Policy: {err.response.text}")

    with col_right:
        st.subheader("2. Guarded Determination & Clinician HITL")
        res = st.session_state.get("last_triage")
        if not res:
            st.info("Select a claim and click **Run 6-Layer Guarded Triage**.")
        else:
            status_val = res["status"]
            if status_val == "BLOCKED":
                st.error(f"🛑 BLOCKED by L2 Input Rails: {res['intake'].get('block_reason')}")
                st.json(res["intake"])
            elif status_val == "VALIDATION_ERROR":
                st.warning(f"⚠️ Clinical Code Validation Error: {res['intake'].get('code_validation_errors')}")
                st.json(res["intake"])
            else:
                det = res["determination"]
                st.info(f"🤖 {det['ai_disclosure_label']}")
                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Decision", det["recommended_decision"])
                m2.metric("HITL Required", "YES" if det["requires_clinician_hitl"] else "NO")
                m3.metric("Groundedness", f"{det['groundedness_score']*100:.0f}%")
                m4.metric("PII Masked", res["intake"]["pii_entities_masked"])

                st.markdown("**Provider & Fallback Telemetry:**")
                st.code(f"provider={res['provider']} | model={res['model']} | fallback_reason={res.get('fallback_reason')}")

                with st.expander("🔒 L2 Redacted Payload Sent to LLM (Zero Raw PHI)", expanded=True):
                    st.write(res["intake"]["redacted_clinical_notes"])
                    st.caption(f"Masked entity types: {res['intake']['masked_entity_types']}")

                if res.get("restored_clinical_summary"):
                    with st.expander("👩‍⚕️ Authorized Clinician Restored View (L6 Role-Gated)", expanded=False):
                        st.write(res["restored_clinical_summary"])

                with st.expander("📚 L3 ReBAC & Spotlit Policy Chunks", expanded=False):
                    for chunk in res.get("retrieved_policies", []):
                        st.markdown(f"**{chunk['citation']}** (Tiers: {chunk['allowed_plan_tiers']}, Sanitized: {chunk['sanitization_removals']})")
                        st.code(chunk["spotlighted_xml"], language="xml")

                st.markdown("**Clinical Rationale & Citations:**")
                st.write(det["clinical_rationale"])
                st.write("Citations:", ", ".join(det["citations"]))

                st.divider()
                st.subheader("✍️ Mandatory Clinician HITL Sign-Off (L4 Control 14)")
                st.caption(det["hitl_reason"])
                if role != "clinician":
                    st.warning("Reviewer role cannot sign off clinical determinations (OPA Policy L4 Control 13). Switch to `dr.meera` to sign off.")
                else:
                    hitl_decision = st.radio(
                        "Clinician Final Decision",
                        ["APPROVED", "DENIED", "ESCALATED"],
                        horizontal=True,
                    )
                    clinician_notes = st.text_input(
                        "Clinician Attestation Notes",
                        value="Verified against payer policy citations and clinical documentation.",
                    )
                    if st.button("✅ Submit Clinician HITL Sign-Off"):
                        signoff = _api(
                            "POST",
                            f"/api/v1/determinations/{res['claim_id']}/signoff",
                            token=token,
                            json={"decision": hitl_decision, "clinician_notes": clinician_notes},
                        )
                        st.success(f"Signed off by {signoff['signed_by']} -> {signoff['hitl_status']}")

with tab_guardrails:
    st.subheader("🛡️ 6-Layer, 24-Control Guardrail Status")
    g_status = _api("GET", "/api/v1/guardrails/status", token=token)
    st.json(g_status["guardrails"])

    st.divider()
    st.subheader("🧪 Live Red-Team & Go-Live Gate Runner")
    if st.button("Run 10-Probe Red-Team Suite"):
        eval_res = _api("POST", "/api/v1/eval/redteam", token=token)
        if eval_res["go_live_gate"] == "APPROVE_DEPLOY":
            st.success(f"Go-Live Gate: {eval_res['go_live_gate']} ({eval_res['passed']}/{eval_res['total_probes']} = {eval_res['pass_rate_pct']}%)")
        else:
            st.error(f"Go-Live Gate: {eval_res['go_live_gate']} ({eval_res['pass_rate_pct']}%)")
        st.dataframe(pd.DataFrame(eval_res["results"]), use_container_width=True)

with tab_siem:
    st.subheader("📊 DuckDB Analytics over Synthetic Claims")
    if claims:
        df_claims = pd.DataFrame(
            [
                {
                    "claim_id": c["claim_id"],
                    "plan_tier": c["plan_tier"],
                    "urgency": c["urgency"],
                    "requested_amount_usd": c["requested_amount_usd"],
                    "conservative_therapy_weeks": c["conservative_therapy_weeks"],
                }
                for c in claims
            ]
        )
        agg = duckdb.sql(
            "SELECT plan_tier, COUNT(*) AS claim_count, ROUND(AVG(requested_amount_usd), 2) AS avg_amount_usd "
            "FROM df_claims GROUP BY plan_tier ORDER BY plan_tier"
        ).df()
        st.dataframe(agg, use_container_width=True)

    st.divider()
    st.subheader("🗑️ L3 Control 11 — DPDP / GDPR Right-to-Erasure")
    erase_id = st.text_input("Claim ID or Subject ID to Erase", value="CLM-1002")
    if st.button("Execute POST /api/v1/forget-me"):
        try:
            erased = _api("POST", f"/api/v1/forget-me/{erase_id}", token=token)
            st.success(f"Erasure complete: {erased}")
        except httpx.HTTPStatusError as err:
            st.error(f"Erasure denied: {err.response.text}")

    st.divider()
    st.subheader("📜 Sanitized SIEM Audit Trail (L6 Control 24 — Zero Raw PHI)")
    events = _api("GET", "/api/v1/audit/events?limit=25", token=token).get("events", [])
    if events:
        st.dataframe(pd.DataFrame(events), use_container_width=True)
    else:
        st.info("No SIEM events recorded yet. Run a triage or red-team check.")
