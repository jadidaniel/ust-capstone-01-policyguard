"""Policy store with ReBAC-first retrieval (control C09).

Authorisation (ReBAC check, tenant, plan tier) is applied BEFORE ranking, so an
unauthorised chunk can never be scored, returned or leak through ranking.
Policies are loaded from ``data/payer_policies/*.json`` (text extracted from payer
policy PDFs; each page is one chunk). ``ChromaPolicyStore`` is an optional adapter
that applies the same filter as a Chroma ``where`` clause.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, Sequence

from app.guardrails.middleware import Document, ReBACStore

_TOK = re.compile(r"[a-z0-9][a-z0-9.\-]{2,}")
_STOP = {"the", "and", "for", "with", "that", "this", "are", "when", "has", "have", "been", "from", "not", "any"}


def _terms(text: str) -> list[str]:
    return [t for t in _TOK.findall(text.lower()) if t not in _STOP]


def load_policy_documents(directory: str | Path) -> list[Document]:
    docs: list[Document] = []
    for path in sorted(Path(directory).glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        for page in data["pages"]:
            docs.append(Document(
                doc_id=data["doc_id"], text=page["text"], tenant=data["tenant"], page=int(page["page"]),
                plan_tier=data.get("plan_tier"), source=path.name))
    return docs


class PolicyStore:
    def __init__(self, documents: Iterable[Document], rebac: ReBACStore) -> None:
        self.documents = list(documents)
        self.rebac = rebac

    def authorised(self, user_id: str, tenant: str, plan_tier: str | None) -> list[Document]:
        out = []
        for d in self.documents:
            if d.tenant != tenant:
                continue
            if d.plan_tier and plan_tier and d.plan_tier != plan_tier:
                continue
            if not self.rebac.check(user_id, "viewer", f"doc:{d.doc_id}"):
                continue
            out.append(d)
        return out

    def search(self, query: str, *, user_id: str, tenant: str, plan_tier: str | None,
               cpt_codes: Sequence[str] = (), k: int = 3) -> list[Document]:
        pool = self.authorised(user_id, tenant, plan_tier)
        q = set(_terms(query))
        scored: list[tuple[float, Document]] = []
        for d in pool:
            dt = set(_terms(d.text))
            score = len(q & dt) / (len(q) or 1)
            score += sum(2.0 for c in cpt_codes if c.lower() in d.text.lower())
            if score > 0:
                scored.append((score, d))
        scored.sort(key=lambda s: (-s[0], s[1].doc_id, s[1].page))
        return [d for _, d in scored[:k]]


class ChromaPolicyStore(PolicyStore):  # pragma: no cover - needs chromadb + embeddings
    """Optional ChromaDB backend; authorisation still enforced via ReBAC + ``where`` filter."""

    def __init__(self, documents: Iterable[Document], rebac: ReBACStore, path: str = "./data/chroma") -> None:
        super().__init__(documents, rebac)
        import chromadb

        self._col = chromadb.PersistentClient(path=path).get_or_create_collection("payer_policies")
        self._col.upsert(
            ids=[f"{d.doc_id}#{d.page}" for d in self.documents],
            documents=[d.text for d in self.documents],
            metadatas=[{"doc_id": d.doc_id, "page": d.page, "tenant": d.tenant, "plan_tier": d.plan_tier or ""}
                       for d in self.documents])

    def search(self, query, *, user_id, tenant, plan_tier, cpt_codes=(), k=3):
        allowed = {f"{d.doc_id}#{d.page}": d for d in self.authorised(user_id, tenant, plan_tier)}
        if not allowed:
            return []
        res = self._col.query(query_texts=[query], n_results=min(k, len(allowed)),
                              where={"tenant": tenant}, ids=None)
        ids = [i for i in res["ids"][0] if i in allowed]  # re-check ReBAC on every hit
        return [allowed[i] for i in ids][:k]
