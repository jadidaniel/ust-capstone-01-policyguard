"""Policy store with ReBAC-first retrieval (control C09).

Authorisation (ReBAC check, tenant, plan tier) is applied BEFORE ranking, so an
unauthorised chunk can never be scored, returned or leak through ranking.
Policies are loaded from ``data/payer_policies/*.json`` and ``*.md`` (each page
is one chunk). ``ChromaPolicyStore`` is an optional adapter that applies the same
filter as a Chroma ``where`` clause with offline hashed embeddings and telemetry disabled.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any, Iterable, Sequence

from app.guardrails.middleware import Document, ReBACStore

_TOK = re.compile(r"[a-z0-9][a-z0-9.\-]{2,}")
_STOP = {"the", "and", "for", "with", "that", "this", "are", "when", "has", "have", "been", "from", "not", "any"}


def _terms(text: str) -> list[str]:
    return [t for t in _TOK.findall(text.lower()) if t not in _STOP]


def _parse_markdown_policy(path: Path) -> list[Document]:
    raw = path.read_text(encoding="utf-8")
    meta: dict[str, str] = {}
    body = raw
    if raw.startswith("---"):
        parts = raw.split("---", 2)
        if len(parts) == 3:
            for line in parts[1].splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip()] = v.strip().strip("\"'")
            body = parts[2]

    doc_id = meta.get("doc_id", path.stem)
    tenant = meta.get("tenant", "payer-a")
    plan_tier = meta.get("plan_tier") or None

    page_split = re.compile(r"(?=^#\s*\[[A-Za-z0-9_.\-]+#Page\d+\])", re.MULTILINE)
    sections = [s.strip() for s in page_split.split(body) if s.strip()] or [body.strip()]
    docs: list[Document] = []
    for idx, sec in enumerate(sections, start=1):
        m = re.search(r"\[([A-Za-z0-9_.\-]+)#(?:Page)?(\d+)\]", sec)
        sec_doc_id = m.group(1) if m else doc_id
        page_num = int(m.group(2)) if m else idx
        # Strip the markdown heading line so policy text matches JSON page chunks cleanly
        body_lines = sec.splitlines()
        if body_lines and body_lines[0].lstrip().startswith("#"):
            clean_text = "\n".join(body_lines[1:]).strip()
        else:
            clean_text = sec.strip()
        docs.append(
            Document(
                doc_id=sec_doc_id,
                text=clean_text,
                tenant=tenant,
                page=page_num,
                plan_tier=plan_tier,
                source=path.name,
            )
        )
    return docs


def load_policy_documents(directory: str | Path) -> list[Document]:
    docs: list[Document] = []
    root = Path(directory)
    for path in sorted(root.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        for page in data["pages"]:
            docs.append(
                Document(
                    doc_id=data["doc_id"],
                    text=page["text"],
                    tenant=data["tenant"],
                    page=int(page["page"]),
                    plan_tier=data.get("plan_tier"),
                    source=path.name,
                )
            )
    for path in sorted(root.glob("*.md")):
        docs.extend(_parse_markdown_policy(path))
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

    def search(
        self,
        query: str,
        *,
        user_id: str,
        tenant: str,
        plan_tier: str | None,
        cpt_codes: Sequence[str] = (),
        k: int = 3,
    ) -> list[Document]:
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


class _OfflineHashEmbedding:
    """Air-gapped deterministic 128-dim embedding function for ChromaPolicyStore."""

    DIM = 128

    def __init__(self) -> None:
        pass

    @staticmethod
    def name() -> str:
        return "policyguard-offline-hash-v1"

    @staticmethod
    def is_legacy() -> bool:
        return False

    def get_config(self) -> dict[str, Any]:
        return {"dim": self.DIM}

    @classmethod
    def build_from_config(cls, config: dict[str, Any]) -> "_OfflineHashEmbedding":
        return cls()

    def embed_query(self, input: list[str]) -> list[list[float]]:
        return self.__call__(input)

    def __call__(self, input: list[str]) -> list[list[float]]:
        vecs: list[list[float]] = []
        for doc in input:
            vec = [0.0] * self.DIM
            for tok in re.findall(r"[a-z0-9_.-]+", doc.lower()):
                digest = hashlib.sha256(tok.encode("utf-8")).digest()
                idx = int.from_bytes(digest[:2], "big") % self.DIM
                sign = 1.0 if (digest[2] % 2 == 0) else -1.0
                vec[idx] += sign * (2.5 if tok.isdigit() and len(tok) == 5 else 1.0)
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            vecs.append([v / norm for v in vec])
        return vecs


class ChromaPolicyStore(PolicyStore):  # pragma: no cover - optional chromadb adapter
    """Optional ChromaDB backend; authorisation still enforced via ReBAC + ``where`` filter."""

    def __init__(self, documents: Iterable[Document], rebac: ReBACStore, path: str = "./data/chroma") -> None:
        super().__init__(documents, rebac)
        import chromadb
        from chromadb.config import Settings

        self._col = chromadb.PersistentClient(
            path=path,
            settings=Settings(anonymized_telemetry=False),
        ).get_or_create_collection(
            "payer_policies",
            embedding_function=_OfflineHashEmbedding(),
        )
        if self.documents:
            self._col.upsert(
                ids=[f"{d.doc_id}#{d.page}" for d in self.documents],
                documents=[d.text for d in self.documents],
                metadatas=[
                    {"doc_id": d.doc_id, "page": d.page, "tenant": d.tenant, "plan_tier": d.plan_tier or ""}
                    for d in self.documents
                ],
            )

    def search(self, query, *, user_id, tenant, plan_tier, cpt_codes=(), k=3):
        allowed = {f"{d.doc_id}#{d.page}": d for d in self.authorised(user_id, tenant, plan_tier)}
        if not allowed:
            return []
        res = self._col.query(
            query_texts=[f"{' '.join(cpt_codes)} {query}"],
            n_results=min(max(k, 3), len(allowed)),
            where={"tenant": tenant},
        )
        ids = [i for i in res["ids"][0] if i in allowed]  # re-check ReBAC on every hit
        return [allowed[i] for i in ids][:k]
