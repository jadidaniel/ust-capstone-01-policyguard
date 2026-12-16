"""
Clinician HITL Dashboard & 24-Control Guardrail Inspector (Streamlit).
Includes username/password login issuing an OIDC Bearer token and role-based UI views.
"""

from __future__ import annotations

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


def _logout() -> None:
    for key in ("access_token", "user_profile", "last_triage", "last_redteam"):
        st.session_state.pop(key, None)


st.title("🏥 UST HealthProof — Healthcare Claims & Prior-Auth Copilot")
st.caption(
    "Claude Sonnet 4.5 + Local Ollama (llama3.1:8b) Fallback | 6-Layer, 24-Control Guardrails | OIDC Bearer Auth & Mandatory Clinician HITL"
)

# Verify backend availability first
try:
    health = _api("GET", "/healthz")
except Exception as exc:  # noqa: BLE001
    st.error(f"FastAPI backend unreachable at {API_BASE_URL}: {exc}")
    st.stop()

# --- Step 1: OIDC User Login Gate (Username + Password -> Bearer JWT) ---
token = st.session_state.get("access_token")
if not token:
    col_login, col_info = st.columns([1.1, 1])
    with col_login:
        st.subheader("🔐 Sign In (OIDC Bearer Authentication)")
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="dr.meera or rev.arjun")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            submitted = st.form_submit_button("Sign In with Bearer Token", type="primary", use_container_width=True)

        if submitted:
            try:
                login_res = _api(
                    "POST",
                    "/api/v1/auth/login",
                    json={"username": username, "password": password},
                )
                bearer = login_res["access_token"]
                profile = _api("GET", "/api/v1/auth/me", token=bearer)
                st.session_state["access_token"] = bearer
                st.session_state["user_profile"] = profile
                st.rerun()
            except httpx.HTTPStatusError as err:
                st.error(f"Login failed ({err.response.status_code}): Invalid username or password.")

    with col_info:
        st.subheader("👥 Available Demo Accounts (RBAC / ReBAC)")
        st.markdown(
            """
| Username | Password | Role | Plan Tiers | Allowed Functionality |
|---|---|---|---|---|
| `dr.meera` | `Meera@Auth2026` | `clinician` | `Gold`, `Silver` | All claims, PHI restoration, Clinician HITL Sign-Off, Circuit Breaker, Red-Team Gate, DPDP Erasure |
| `rev.arjun` | `Arjun@Review2026` | `reviewer` | `Silver` only | `Silver` claims only (ReBAC), redacted view only, read-only guardrail & SIEM view (HITL/Erasure/Admin locked) |
            """
        )
        st.info(
            "After sign-in, all API calls carry `Authorization: Bearer <OIDC_JWT>` and the UI adapts to the scopes inside your token."
        )
    st.stop()

# Validate active Bearer token on each render via /api/v1/auth/me
try:
    profile = _api("GET", "/api/v1/auth/me", token=token)
    st.session_state["user_profile"] = profile
except httpx.HTTPStatusError:
    st.warning("Session expired or invalid Bearer token. Please sign in again.")
    _logout()
    st.rerun()

user_id = profile["user_id"]
display_name = profile["display_name"]
role = profile["role"]
allowed_tiers = profile["allowed_plan_tiers"]
scopes = set(profile.get("scopes", []))

# --- Sidebar: Authenticated Identity & Scoped Controls ---
with st.sidebar:
    st.header("🪪 Authenticated Session")
    st.success(f"**{display_name}**")
    st.markdown(
        f"- **User ID:** `{user_id}`\n"
        f"- **Role:** `{role}`\n"
        f"- **Plan Tiers (ReBAC):** `{', '.join(allowed_tiers)}`\n"
        f"- **Auth Method:** `{profile['auth_method']}`"
    )
    st.caption(f"Bearer Token: `Bearer {token[:18]}...{token[-8:]}`")
    if st.button("🚪 Sign Out / Switch User", use_container_width=True):
        _logout()
        st.rerun()

    st.divider()
    st.caption(f"Backend Online | Policies Indexed: {health['policies_indexed']}")

    force_fallback = False
    if "gateway:admin" in scopes:
        st.subheader("⚡ L1 Circuit Breaker (Clinician/Admin)")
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
    else:
        st.info("⚡ Circuit Breaker controls require `gateway:admin` scope (`clinician`/`admin`).")

# --- Role-Aware Navigation Tabs ---
tab_triage, tab_guardrails, tab_siem = st.tabs(
    ["🩺 Prior-Auth Triage & HITL", "🛡️ 24 Guardrails & Red-Team Gate", "📜 SIEM Audit, DuckDB & Erasure"]
)

with tab_triage:
    claims_resp = _api("GET", "/api/v1/claims", token=token)
    claims = claims_resp.get("claims", [])
    claim_map = {c["claim_id"]: c for c in claims}

    col_left, col_right = st.columns([1, 1.4])
    with col_left:
        st.subheader(f"1. Select Claim ({', '.join(allowed_tiers)} Scope)")
        if not claim_map:
            st.warning("No claims authorized for your plan tier.")
            selected_id = None
        else:
            selected_id = st.selectbox(
                "Authorized Claims (ReBAC filtered by Bearer Token)",
                options=list(claim_map.keys()),
                format_func=lambda cid: f"{cid} | {claim_map[cid]['plan_tier']} | CPT {claim_map[cid]['cpt_codes']} | {claim_map[cid]['urgency'].upper()}",
            )
            st.json(claim_map[selected_id])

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
            st.info("Select an authorized claim and click **Run 6-Layer Guarded Triage**.")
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

                if res.get("restored_clinical_summary") and role in ("clinician", "admin"):
                    with st.expander("👩‍⚕️ Authorized Clinician Restored View (L6 Role-Gated)", expanded=False):
                        st.write(res["restored_clinical_summary"])
                elif role == "reviewer":
                    st.caption("🔒 Raw PHI restoration is hidden for `reviewer` role (L6 Output DLP).")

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
                if "hitl:signoff" not in scopes:
                    st.warning(
                        f"Your role (`{role}`) does not hold `hitl:signoff` scope (enforced by OPA Policy L4 Control 13). "
                        "Sign in as `dr.meera` to approve or deny clinical determinations."
                    )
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
    if "eval:run" not in scopes:
        st.info("Red-Team Go-Live Gate execution requires `eval:run` scope (`clinician`/`admin`).")
    else:
        if st.button("Run 10-Probe Red-Team Suite"):
            eval_res = _api("POST", "/api/v1/eval/redteam", token=token)
            st.session_state["last_redteam"] = eval_res
        eval_res = st.session_state.get("last_redteam")
        if eval_res:
            if eval_res["go_live_gate"] == "APPROVE_DEPLOY":
                st.success(f"Go-Live Gate: {eval_res['go_live_gate']} ({eval_res['passed']}/{eval_res['total_probes']} = {eval_res['pass_rate_pct']}%)")
            else:
                st.error(f"Go-Live Gate: {eval_res['go_live_gate']} ({eval_res['pass_rate_pct']}%)")
            st.dataframe(pd.DataFrame(eval_res["results"]), use_container_width=True)

with tab_siem:
    st.subheader(f"📊 DuckDB Analytics over Authorized Claims ({', '.join(allowed_tiers)})")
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
    if "erasure:write" not in scopes:
        st.info("DPDP/GDPR Right-to-Erasure requires `erasure:write` scope (`clinician`/`admin`).")
    else:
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
        st.info("No SIEM events recorded yet. Run a triage or login check.")
