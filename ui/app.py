"""Clinician HITL dashboard (Streamlit). Run: streamlit run ui/app.py"""

import json
import os

import httpx
import streamlit as st

API = os.getenv("API_URL", "http://localhost:8000")
SAMPLE = os.path.join(os.path.dirname(__file__), "..", "data", "fhir", "sample_claim.json")

st.set_page_config(page_title="PolicyGuard HITL", layout="wide")
st.title("PolicyGuard: Prior-Auth Clinician Review")
st.warning("AI-generated drafts only. A clinician must sign off before any determination is final.")

token = st.sidebar.text_input("OIDC bearer token", type="password")
headers = {"Authorization": f"Bearer {token}"}
claim_text = st.text_area("Synthetic claim JSON", open(SAMPLE, encoding="utf-8").read(), height=260)

if st.button("Run triage") and token:
    try:
        r = httpx.post(f"{API}/api/v1/triage", json={"claim": json.loads(claim_text)}, headers=headers, timeout=60)
        r.raise_for_status()
        st.session_state["brief"] = r.json()
    except (httpx.HTTPError, json.JSONDecodeError) as e:
        st.error(f"Request failed: {type(e).__name__}")

brief = st.session_state.get("brief")
if brief:
    if brief.get("status") == "BLOCKED":
        st.error(f"Draft blocked by guardrail {brief.get('blocked_by')}. No memo was produced.")
        st.json(brief.get("failed_controls", []))
    c1, c2, c3 = st.columns(3)
    c1.metric("Recommendation", brief.get("recommendation", "-"))
    c2.metric("Confidence", f"{brief.get('confidence', 0):.0%}")
    c3.metric("Urgency", brief.get("urgency", "-"))
    st.subheader("Draft summary")
    st.write(brief.get("summary", ""))  # rendered as text, not HTML
    st.caption("Citations: " + (", ".join(brief.get("citations", [])) or "none"))
    if brief.get("missing_codes") or brief.get("invalid_codes"):
        st.error(f"Missing: {brief.get('missing_codes')}  Invalid: {brief.get('invalid_codes')}")
    st.caption(brief.get("ai_label", ""))
    st.divider()
    ok = st.checkbox("I have reviewed the evidence and policy citations and take clinical responsibility")
    decision = st.radio("Decision", ["approve", "deny", "request_info"], horizontal=True)
    why = st.text_area("Rationale (required)")
    if st.button("Sign off", disabled=not (ok and len(why) >= 3)):
        r = httpx.post(f"{API}/api/v1/signoff", headers=headers, timeout=30,
                       json={"claim_id": brief["claim_id"], "decision": decision, "rationale": why})
        if r.is_success:
            st.success("Signed off")
        else:
            st.error(f"Sign-off refused ({r.status_code})")
