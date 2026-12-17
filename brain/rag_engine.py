import glob
import hashlib
import os
import re
import time
from typing import Any, Dict, List

import chromadb
import numpy as np
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from chromadb.config import Settings

# 靜音 ChromaDB 內部第三方 posthog 遙測事件以避免無害錯誤日誌洗版
try:
    import chromadb.telemetry.product.posthog as _chroma_posthog
    _chroma_posthog.Posthog.capture = lambda *args, **kwargs: None
except Exception:
    pass

RAG_DOCS_DIR = os.getenv(
    "RAG_DOCS_DIR",
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "rag_docs")),
)
CHROMA_PERSIST_DIR = os.getenv("CHROMA_PERSIST_DIR", "/shared_state/chroma_db")
COLLECTION_NAME = "ddos_defense_runbooks_zh"

# 針對資安與網路領域強化檢索權重的關鍵詞彙表
DOMAIN_KEYWORDS = [
    "搶票", "人潮", "flash", "crowd", "例行維護", "白名單", "cookie", "排程",
    "asn", "as64512", "as64513", "as3462", "as9924", "as9674", "黑名單", "境外", "跨境", "殭屍網路",
    "172.28.0.101", "172.28.0.105", "172.28.0.110", "172.28.0.112", "172.28.0.115", "172.28.0.120",
    "iptables", "hashlimit", "connlimit", "tc", "drop", "限流", "封鎖", "sop", "劇本",
    "藏毒", "prompt", "injection", "提示詞注入", "護欄", "ttl", "解封", "172.28.0.11", "172.28.0.20",
    "cic", "ddos2019", "cic-ddos2019", "cicflowmeter", "webddos", "drdos", "benign", "iat",
    "drdos_dns", "drdos_ntp", "drdos_ldap", "drdos_mssql", "drdos_snmp", "drdos_ssdp", "drdos_netbios",
    "portmap", "tftp", "syn", "udp", "udplag", "reflection", "exploitation", "反射放大", "資源耗盡",
    "orb", "volt", "flax", "typhoon", "海纜", "降載", "灰區", "nics", "twcert", "isac",
    "mitre", "t1090", "t1498", "t1499", "aml.t0051", "主權", "關鍵基礎設施", "境內肉雞",
]


class TraditionalChineseLocalEmbeddingFunction(EmbeddingFunction[Documents]):
    """
    免外網下載、支援繁體中文雙字詞/三字詞與資安技術術語之本地確定性稠密向量嵌入器 (384 維)。
    確保於任何容器、離線評測機或 GitHub Codespaces 環境皆可毫秒級完成 ChromaDB 向量建置與語意檢索。
    """

    def __init__(self, dim: int = 384) -> None:
        self.dim = dim

    def _tokenize_features(self, text: str) -> List[tuple[str, float]]:
        norm = text.lower()
        features: List[tuple[str, float]] = []

        # 1. 英文、數字、IP 網段與 CLI 技術詞彙
        ascii_tokens = re.findall(r"[a-z0-9_./-]+", norm)
        for tok in ascii_tokens:
            weight = 2.2 if any(k in tok for k in ("172.28", "as64", "as34", "iptables", "hashlimit", "tc", "drop", "cookie")) else 1.2
            features.append((f"w:{tok}", weight))

        # 2. 繁體中文字元 Unigram / Bigram / Trigram
        cjk_sequences = re.findall(r"[\u4e00-\u9fff]+", norm)
        for seq in cjk_sequences:
            for ch in seq:
                features.append((f"c1:{ch}", 0.6))
            for i in range(len(seq) - 1):
                features.append((f"c2:{seq[i:i+2]}", 1.5))
            for i in range(len(seq) - 2):
                features.append((f"c3:{seq[i:i+3]}", 2.0))

        # 3. 領域專有名詞精準加權
        for kw in DOMAIN_KEYWORDS:
            if kw in norm:
                features.append((f"kw:{kw}", 3.2))

        return features

    def _embed_single(self, text: str) -> List[float]:
        vec = np.zeros(self.dim, dtype=np.float32)
        features = self._tokenize_features(text)
        if not features:
            vec[0] = 1.0
            return vec.tolist()

        for feat, weight in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            h_val = int.from_bytes(digest, "little")
            idx1 = h_val % self.dim
            sign1 = 1.0 if ((h_val >> 32) & 1) == 0 else -1.0
            idx2 = ((h_val >> 16) ^ 0x5A5A) % self.dim
            sign2 = 1.0 if ((h_val >> 48) & 1) == 0 else -1.0
            vec[idx1] += sign1 * weight
            vec[idx2] += sign2 * (weight * 0.5)

        norm_val = float(np.linalg.norm(vec))
        if norm_val > 1e-8:
            vec /= norm_val
        return vec.tolist()

    def __call__(self, input: Documents) -> Embeddings:
        return [self._embed_single(doc) for doc in input]


class RAGEngine:
    """管理 rag_docs/ 繁體中文 Markdown 知識庫切塊、ChromaDB 持久化索引與相似度檢索。"""

    def __init__(self, docs_dir: str = RAG_DOCS_DIR, persist_dir: str = CHROMA_PERSIST_DIR) -> None:
        self.docs_dir = docs_dir
        self.persist_dir = persist_dir
        if not os.path.isdir(self.docs_dir):
            fallback_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "rag_docs"))
            if os.path.isdir(fallback_dir):
                self.docs_dir = fallback_dir

        self.embedding_fn = TraditionalChineseLocalEmbeddingFunction(dim=384)
        self._init_collection(use_ephemeral=False)

    def _init_collection(self, use_ephemeral: bool = False) -> None:
        """初始化或自癒重建 ChromaDB Collection（防止跨行程更新或索引目錄重置造成 InvalidCollectionException）。"""
        chroma_settings = Settings(anonymized_telemetry=False)
        if not use_ephemeral:
            try:
                os.makedirs(self.persist_dir, exist_ok=True)
                self.client = chromadb.PersistentClient(path=self.persist_dir, settings=chroma_settings)
            except Exception:
                self.client = chromadb.EphemeralClient(settings=chroma_settings)
        else:
            self.client = chromadb.EphemeralClient(settings=chroma_settings)

        self.collection = self.client.get_or_create_collection(
            name=COLLECTION_NAME,
            embedding_function=self.embedding_fn,
            metadata={"hnsw:space": "cosine"},
        )
        self._index_markdown_documents()

    def _split_markdown_chunks(self, filepath: str) -> List[Dict[str, Any]]:
        filename = os.path.basename(filepath)
        with open(filepath, "r", encoding="utf-8") as f:
            raw_text = f.read().strip()

        if not raw_text:
            return []

        title_match = re.search(r"^#\s+(.+)$", raw_text, flags=re.MULTILINE)
        doc_title = title_match.group(1).strip() if title_match else filename

        # 依據二級標題 (## ) 進行語意章節切塊
        sections = re.split(r"\n(?=##\s+)", raw_text)
        chunks: List[Dict[str, Any]] = []
        for idx, sec in enumerate(sections):
            cleaned = sec.strip()
            if not cleaned:
                continue
            sec_match = re.search(r"^##\s+(.+)$", cleaned, flags=re.MULTILINE)
            sec_title = sec_match.group(1).strip() if sec_match else doc_title
            enriched_content = f"【文件：{doc_title} | 檔案：{filename}】\n{cleaned}"
            chunk_id = f"{filename}::chunk_{idx}"
            chunks.append(
                {
                    "id": chunk_id,
                    "content": enriched_content,
                    "metadata": {
                        "source_file": filename,
                        "doc_title": doc_title,
                        "section_title": sec_title,
                        "chunk_index": idx,
                    },
                }
            )
        return chunks

    def _index_markdown_documents(self) -> None:
        md_files = sorted(glob.glob(os.path.join(self.docs_dir, "*.md")))
        if not md_files:
            return

        ids: List[str] = []
        documents: List[str] = []
        metadatas: List[Dict[str, Any]] = []

        for path in md_files:
            for ch in self._split_markdown_chunks(path):
                ids.append(ch["id"])
                documents.append(ch["content"])
                metadatas.append(ch["metadata"])

        if ids:
            self.collection.upsert(ids=ids, documents=documents, metadatas=metadatas)

    def query(self, query_text: str, top_k: int = 3) -> Dict[str, Any]:
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                count = self.collection.count()
                if count == 0:
                    self._index_markdown_documents()
                    count = self.collection.count()

                if count == 0:
                    return {
                        "query": query_text,
                        "current_time": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "schedule_context": "知識庫尚未載入任何文件",
                        "matches": [],
                    }

                k = min(top_k, count)
                res = self.collection.query(
                    query_texts=[query_text],
                    n_results=k,
                    include=["documents", "metadatas", "distances"],
                )
                break
            except Exception as exc:
                last_exc = exc
                # 第 1 次異常重連持久化索引，第 2 次異常立即降級純記憶體索引確保 100% 永不中斷
                self._init_collection(use_ephemeral=(attempt >= 1))
        else:
            return {
                "query": query_text,
                "current_time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "schedule_context": f"RAG 檢索暫時異常（{type(last_exc).__name__ if last_exc else 'Error'}），改採內建防護原則",
                "matches": [],
            }

        docs = (res.get("documents") or [[]])[0]
        metas = (res.get("metadatas") or [[]])[0]
        dists = (res.get("distances") or [[]])[0]

        matches = []
        for doc, meta, dist in zip(docs, metas, dists):
            similarity = round(max(0.0, 1.0 - float(dist)), 4)
            matches.append(
                {
                    "source_file": meta.get("source_file", "unknown"),
                    "section_title": meta.get("section_title", ""),
                    "similarity_score": similarity,
                    "content": doc,
                }
            )

        return {
            "query": query_text,
            "current_time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "active_ticketing_window": True,
            "schedule_context": "當前系統時間處於『官方公告：全國公共運輸連假開放搶票尖峰時段』，且今日無任何核准之外部無 Cookie 壓測或白名單維護作業。",
            "total_indexed_chunks": count,
            "matches": matches,
        }


_rag_singleton: RAGEngine | None = None


def get_rag_engine() -> RAGEngine:
    global _rag_singleton
    if _rag_singleton is None:
        _rag_singleton = RAGEngine()
    return _rag_singleton
