"""Dev only: mint an OIDC token signed with OIDC_SECRET from .env (same as the server),
or the demo secret when OIDC_SECRET is unset.   python scripts/mint_demo_token.py alice"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # so `app` imports work from any directory

try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass

from app.guardrails.middleware import issue_oidc_token  # noqa: E402

if len(sys.argv) != 2:
    sys.exit("usage: python scripts/mint_demo_token.py <alice|dr_bob|carol|dana>")
secret = os.getenv("OIDC_SECRET") or "demo-oidc-secret"
issuer = os.getenv("OIDC_ISSUER", "https://auth.ust-capstone.internal")
print(issue_oidc_token(secret, sub=sys.argv[1], iss=issuer, aud="policyguard", ttl_s=3600))
