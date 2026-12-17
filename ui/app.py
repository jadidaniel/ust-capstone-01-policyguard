"""Clinician HITL dashboard (Streamlit). Run: streamlit run ui/app.py"""

import json
import os

import httpx
import streamlit as st

API = os.getenv("API_URL", "http://127.0.0.1:8000")

st.set_page_config(page_title="PolicyGuard HITL", layout="wide")
st.title("PolicyGuard: Prior-Auth Clinician Review")
st.warning("AI-generated drafts only. A clinician must sign off before any determination is final.")


def _logout() -> None:
    for key in ("bearer_token", "brief", "smoke_result", "selected_claim_id"):
        st.session_state.pop(key, None)


token = st.session_state.get("bearer_token", "")
if not token:
    col_login, col_accounts = st.columns([1.1, 1])
    with col_login:
        st.subheader("Sign In (OIDC Bearer Token Authentication)")
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="dr_bob or alice")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            submit = st.form_submit_button("Sign In", type="primary", use_container_width=True)
        if submit:
            try:
                r = httpx.post(
                    f"{API}/api/v1/auth/login",
                    json={"username": username, "password": password},
                    timeout=15,
                )
                if r.is_success:
                    st.session_state["bearer_token"] = r.json()["access_token"]
                    st.rerun()
                else:
                    st.error(f"Login failed ({r.status_code}): Invalid username or password.")
            except httpx.HTTPError as e:
                st.error(f"Backend unreachable at {API}: {type(e).__name__}")

    with col_accounts:
        st.subheader("Configured Login Users (RBAC)")
        st.markdown(
            """
| Username | Password | Role | Permitted Functionality |
|---|---|---|---|
| `dr_bob` | `Bob@Clinician2026` | `clinician_reviewer` | Triage, Smoke Test, Reset Queue, **Clinician HITL Sign-Off** |
| `alice` | `Alice@Analyst2026` | `claims_analyst` | Triage, Smoke Test (**HITL Sign-Off restricted**) |
            """
        )
        st.info("Signing in issues an OIDC Bearer JWT used on every API call (`/api/v1/auth/me`, `/claims`, `/triage`, `/signoff`).")
    st.stop()

headers = {"Authorization": f"Bearer {token}"}
try:
    me_resp = httpx.get(f"{API}/api/v1/auth/me", headers=headers, timeout=10)
    if not me_resp.is_success:
        st.warning("Bearer token expired or invalid. Please sign in again.")
        _logout()
        st.rerun()
    profile = me_resp.json()
except httpx.HTTPError as e:
    st.error(f"Failed to verify Bearer token at {API}: {type(e).__name__}")
    st.stop()

caps = profile.get("capabilities", {})

with st.sidebar:
    st.subheader("Authenticated Session")
    st.success(f"**{profile['display_name']}**")
    st.markdown(
        f"- **User:** `{profile['user_id']}`\n"
        f"- **Role:** `{profile['role']}`\n"
        f"- **Tenant:** `{profile['tenant']}`\n"
        f"- **ReBAC Docs:** `{', '.join(profile.get('allowed_docs', [])) or 'none'}`"
    )
    st.caption(f"Bearer: `{token[:18]}...{token[-8:]}`")
    if st.button("Sign Out / Switch User", use_container_width=True):
        _logout()
        st.rerun()
    st.divider()
    if st.button("Run Smoke Test", use_container_width=True):
        sr = httpx.post(f"{API}/api/v1/smoke-test", headers=headers, timeout=30)
        if sr.is_success:
            st.session_state["smoke_result"] = sr.json()
        else:
            st.error(f"Smoke test failed ({sr.status_code})")
    if st.session_state.get("smoke_result"):
        st.json(st.session_state["smoke_result"])

    if caps.get("can_signoff", False):
        st.divider()
        if st.button("Reset Processed Queue", use_container_width=True):
            rr = httpx.post(f"{API}/api/v1/claims/reset", headers=headers, timeout=15)
            if rr.is_success:
                st.session_state.pop("brief", None)
                st.rerun()

# --- Claim Queue Selection (Unprocessed vs All) ---
unprocessed_only = st.checkbox("Only show claims not yet processed", value=True)
claims_resp = httpx.get(
    f"{API}/api/v1/claims",
    params={"unprocessed_only": str(unprocessed_only).lower()},
    headers=headers,
    timeout=15,
)
claims_data = claims_resp.json() if claims_resp.is_success else {"claims": [], "unprocessed_count": 0, "processed_count": 0, "processed_history": []}
claims_list = claims_data.get("claims", [])

m1, m2 = st.columns(2)
m1.metric("Unprocessed Claims Remaining", claims_data.get("unprocessed_count", 0))
m2.metric("Processed Claims", claims_data.get("processed_count", 0))

if not claims_list:
    st.success("All authorized claims have been processed! Uncheck the filter above or click **Reset Processed Queue** (clinician) to replay.")
    claim_text = ""
else:
    claim_map = {}
    labels = {}
    for c in claims_list:
        cid = c.get("id", "unknown")
        clean_claim = {k: v for k, v in c.items() if k != "processing_status"}
        claim_map[cid] = clean_claim
        cpts = [
            coding.get("code", "")
            for item in c.get("item", [])
            for coding in (item.get("productOrService", {}).get("coding", []) or [])
        ]
        labels[cid] = (
            f"{cid} | {c.get('plan_tier', '-')} | CPT {','.join(cpts) or 'missing'} | "
            f"{c.get('priority', 'routine')} [{c.get('processing_status', 'UNPROCESSED')}]"
        )

    selected_id = st.selectbox(
        "Select Claim to Process",
        options=list(claim_map.keys()),
        format_func=lambda cid: labels[cid],
    )
    claim_text = st.text_area(
        f"Claim Payload ({selected_id})",
        value=json.dumps(claim_map[selected_id], indent=2),
        height=240,
        key=f"claim_editor_{selected_id}_{unprocessed_only}",
    )

    if st.button("Run triage", type="primary", disabled=not caps.get("can_triage", False)):
        try:
            r = httpx.post(f"{API}/api/v1/triage", json={"claim": json.loads(claim_text)}, headers=headers, timeout=60)
            r.raise_for_status()
            st.session_state["brief"] = r.json()
            st.rerun()
        except (httpx.HTTPError, json.JSONDecodeError) as e:
            st.error(f"Request failed: {type(e).__name__}")

brief = st.session_state.get("brief")
if brief:
    st.divider()
    st.subheader(f"Triage Result — {brief.get('claim_id', '-')}")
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

    st.subheader("Clinician HITL Sign-Off")
    if brief.get("status") == "BLOCKED":
        st.warning("This claim was blocked by input/output guardrails (e.g., prompt injection `C05`) and cannot be approved.")
    elif not caps.get("can_signoff", False):
        st.info(
            f"Signed in as `{profile['user_id']}` (`{profile['role']}`). "
            "Clinician HITL Sign-Off is restricted to `clinician_reviewer` (`dr_bob`)."
        )
    else:
        ok = st.checkbox("I have reviewed the evidence and policy citations and take clinical responsibility")
        decision = st.radio("Decision", ["approve", "deny", "request_info"], horizontal=True)
        why = st.text_area("Rationale (required)")
        if st.button("Sign off", disabled=not (ok and len(why) >= 3)):
            r = httpx.post(
                f"{API}/api/v1/signoff",
                headers=headers,
                timeout=30,
                json={"claim_id": brief["claim_id"], "decision": decision, "rationale": why},
            )
            if r.is_success:
                st.success(f"Signed off ({r.json()['status']})")
            else:
                st.error(f"Sign-off refused ({r.status_code})")

processed_history = claims_data.get("processed_history", [])
if processed_history:
    with st.expander(f"Processed Claims History ({len(processed_history)})", expanded=False):
        st.dataframe(processed_history, use_container_width=True)
