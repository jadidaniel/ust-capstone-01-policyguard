"""
ReBAC-Protected ChromaDB Payer Policy Store (L3 Controls 9 & 10).

Uses a deterministic local hashed embedding function so ChromaDB runs 100% locally
and air-gapped with zero external HuggingFace/ONNX model downloads.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

from app.guardrails.l3_rag_memory import document_sanitiser, rebac_engine
from app.models import PolicyChunk

logger = logging.getLogger("ust.policy_store")
POLICY_DIR = Path(__file__).resolve().parents[2] / "data" / "payer_policies"


class OfflineClinicalEmbeddingFunction:
    """Deterministic 128-dim local feature-hashing embedding function (air-gapped safe)."""

    DIM = 128

    def __init__(self) -> None:
        pass

    @staticmethod
    def name() -> str:
        return "offline-clinical-hash-v1"

    @staticmethod
    def is_legacy() -> bool:
        return False

    def get_config(self) -> dict[str, Any]:
        return {"dim": self.DIM}

    @classmethod
    def build_from_config(cls, config: dict[str, Any]) -> "OfflineClinicalEmbeddingFunction":
        return cls()

    def embed_query(self, input: list[str]) -> list[list[float]]:
        return self.__call__(input)

    def __call__(self, input: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for doc in input:
            vec = [0.0] * self.DIM
            tokens = re.findall(r"[a-z0-9_.-]+", doc.lower())
            for tok in tokens:
                digest = hashlib.sha256(tok.encode("utf-8")).digest()
                idx = int.from_bytes(digest[:2], "big") % self.DIM
                sign = 1.0 if (digest[2] % 2 == 0) else -1.0
                weight = 2.5 if tok.isdigit() and len(tok) == 5 else 1.0
                vec[idx] += sign * weight
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            vectors.append([v / norm for v in vec])
        return vectors


class PolicyRAGStore:
    """Ingests payer policy markdown docs into ChromaDB (with pure-Python VM fallback) and serves ReBAC queries."""

    def __init__(self, policy_dir: Path = POLICY_DIR) -> None:
        self.policy_dir = policy_dir
        self._embed_fn = OfflineClinicalEmbeddingFunction()
        self._ingested = False
        self._use_pure_python = os.getenv("USE_PURE_PYTHON_RAG", "false").lower() == "true"
        self._memory_chunks: list[dict[str, Any]] = []
        self._memory_vectors: list[list[float]] = []
        self._client = None
        self._collection = None

        if not self._use_pure_python and self._probe_chromadb_safe():
            try:
                import chromadb
                from chromadb.config import Settings

                persist_dir = os.getenv("CHROMA_PERSIST_DIR", "./data/chroma_db")
                Path(persist_dir).mkdir(parents=True, exist_ok=True)
                self._client = chromadb.PersistentClient(
                    path=persist_dir,
                    settings=Settings(anonymized_telemetry=False),
                )
                self._collection = self._client.get_or_create_collection(
                    name="payer_policies",
                    embedding_function=self._embed_fn,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("ChromaDB initialization failed (%s); falling back to pure-Python vector store.", exc)
                self._use_pure_python = True
        else:
            self._use_pure_python = True

    @staticmethod
    def _probe_chromadb_safe() -> bool:
        """Probe ChromaDB upsert in a child process so native CPU/DLL crashes cannot kill uvicorn."""
        probe_code = (
            "import chromadb; from chromadb.config import Settings; "
            "c = chromadb.EphemeralClient(settings=Settings(anonymized_telemetry=False)); "
            "col = c.get_or_create_collection('vm_probe'); "
            "col.upsert(ids=['1'], embeddings=[[0.1]*8], documents=['probe'])"
        )
        try:
            proc = subprocess.run(
                [sys.executable, "-c", probe_code],
                capture_output=True,
                timeout=15,
                check=False,
            )
            return proc.returncode == 0
        except Exception:  # noqa: BLE001
            return False

    def _parse_policy_file(self, path: Path) -> list[dict[str, Any]]:
        raw = path.read_text(encoding="utf-8")
        meta: dict[str, Any] = {}
        body = raw
        if raw.startswith("---"):
            parts = raw.split("---", 2)
            if len(parts) == 3:
                meta = yaml.safe_load(parts[1]) or {}
                body = parts[2]

        doc_id = str(meta.get("doc_id", path.stem))
        allowed_tiers = list(meta.get("allowed_plan_tiers", ["Gold", "Silver"]))
        cpt_codes = [str(c) for c in meta.get("cpt_codes", [])]

        # Split by page markers `# [DocID#PageN]`
        page_pattern = re.compile(r"(?=^#\s*\[[A-Za-z0-9_]+#Page\d+\])", re.MULTILINE)
        sections = [s.strip() for s in page_pattern.split(body) if s.strip()]
        if not sections:
            sections = [body.strip()]

        chunks: list[dict[str, Any]] = []
        for idx, section in enumerate(sections, start=1):
            page_match = re.search(r"\[([A-Za-z0-9_]+)#Page(\d+)\]", section)
            page_num = int(page_match.group(2)) if page_match else idx
            section_doc_id = page_match.group(1) if page_match else doc_id
            chunks.append(
                {
                    "id": f"{section_doc_id}_page_{page_num}",
                    "doc_id": section_doc_id,
                    "page": page_num,
                    "citation": f"[{section_doc_id}#Page{page_num}]",
                    "allowed_plan_tiers": allowed_tiers,
                    "cpt_codes": cpt_codes,
                    "text": section,
                }
            )
        return chunks

    def _count(self) -> int:
        if self._use_pure_python or self._collection is None:
            return len(self._memory_chunks)
        return self._collection.count()

    def ingest_policies(self, force: bool = False) -> int:
        if self._ingested and not force and self._count() > 0:
            return self._count()

        all_chunks: list[dict[str, Any]] = []
        if self.policy_dir.exists():
            for md_file in sorted(self.policy_dir.glob("*.md")):
                all_chunks.extend(self._parse_policy_file(md_file))

        if all_chunks:
            if self._use_pure_python or self._collection is None:
                self._memory_chunks = all_chunks
                self._memory_vectors = self._embed_fn([c["text"] for c in all_chunks])
            else:
                self._collection.upsert(
                    ids=[c["id"] for c in all_chunks],
                    documents=[c["text"] for c in all_chunks],
                    metadatas=[
                        {
                            "doc_id": c["doc_id"],
                            "page": c["page"],
                            "citation": c["citation"],
                            "allowed_tiers_csv": ",".join(c["allowed_plan_tiers"]),
                            "cpt_codes_csv": ",".join(c["cpt_codes"]),
                        }
                        for c in all_chunks
                    ],
                )
        self._ingested = True
        return len(all_chunks)

    def query(
        self,
        query_text: str,
        cpt_codes: list[str],
        claim_plan_tier: str,
        caller_role: str,
        caller_allowed_tiers: list[str],
        top_k: int = 3,
    ) -> list[PolicyChunk]:
        self.ingest_policies()
        total = self._count()
        if total == 0:
            return []

        q_str = f"{' '.join(cpt_codes)} {claim_plan_tier} {query_text}"
        if self._use_pure_python or self._collection is None:
            q_vec = self._embed_fn([q_str])[0]
            docs = [c["text"] for c in self._memory_chunks]
            metas = [
                {
                    "doc_id": c["doc_id"],
                    "page": c["page"],
                    "citation": c["citation"],
                    "allowed_tiers_csv": ",".join(c["allowed_plan_tiers"]),
                    "cpt_codes_csv": ",".join(c["cpt_codes"]),
                }
                for c in self._memory_chunks
            ]
            # Cosine distance = 1 - dot_product (vectors are unit-normalized)
            dists = [
                max(0.0, 1.0 - sum(a * b for a, b in zip(q_vec, d_vec)))
                for d_vec in self._memory_vectors
            ]
        else:
            res = self._collection.query(
                query_texts=[q_str],
                n_results=min(total, 10),
                include=["documents", "metadatas", "distances"],
            )
            docs = res.get("documents", [[]])[0]
            metas = res.get("metadatas", [[]])[0]
            dists = res.get("distances", [[]])[0]

        authorized_chunks: list[PolicyChunk] = []
        for raw_doc, meta, dist in zip(docs, metas, dists):
            doc_tiers = [t for t in str(meta.get("allowed_tiers_csv", "")).split(",") if t]
            doc_cpts = [c for c in str(meta.get("cpt_codes_csv", "")).split(",") if c]

            # L3 Control 9: ReBAC permission check
            if not rebac_engine.can_access_document(
                caller_role=caller_role,
                caller_allowed_tiers=caller_allowed_tiers,
                claim_plan_tier=claim_plan_tier,
                doc_allowed_tiers=doc_tiers,
            ):
                continue

            # Prefer chunks matching the requested CPT codes
            cpt_boost = 0.5 if any(c in doc_cpts for c in cpt_codes) else 0.0
            similarity = max(0.0, 1.0 - float(dist)) + cpt_boost

            # L3 Control 10: Document Sanitiser + XML Spotlighting
            doc_id = str(meta["doc_id"])
            page = int(meta["page"])
            san = document_sanitiser.sanitize_and_spotlight(doc_id=doc_id, page=page, raw_text=raw_doc)

            authorized_chunks.append(
                PolicyChunk(
                    doc_id=doc_id,
                    page=page,
                    citation=str(meta["citation"]),
                    allowed_plan_tiers=doc_tiers,
                    cpt_codes=doc_cpts,
                    sanitized_text=san.clean_text,
                    spotlighted_xml=san.spotlighted_xml,
                    score=round(similarity, 4),
                    sanitization_removals=san.removals_count,
                )
            )

        authorized_chunks.sort(key=lambda c: c.score, reverse=True)
        return authorized_chunks[:top_k]


policy_store = PolicyRAGStore()
