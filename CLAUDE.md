# CLAUDE.md — Claude Code 專案協作指令

> **必讀**：本專案完整架構地圖、API 端點、修改任務索引與已知地雷清單皆維護於同目錄之 **`AGENTS.md`**。開始分析或修改程式碼前，請先完整閱讀 `AGENTS.md`（研究文獻量化對照請見 `docs/literature_comparison_report.md`）。

## 快速架構摘要
- **5 容器虛擬網路 (`172.28.0.0/24`)**：`edge-router` (`.10`, `:9000`, Linux `tc` 10M↔3M + `iptables` + `tshark`)、`legit-users` (`.11`, SLA 探測)、`traffic-sim` (`.12` + 別名 `.101`–`.120`, `:9001`, 真實 L4/L7 重放)、`web-server` (`.20`, `:8000`, FastAPI + UDP sink)、`brain` (`.30`, `:8501` Streamlit UI + `:9002` FastAPI daemon)。
- **核心防禦閉環**：`edge-router/monitor.py` → `brain/agent.py`（ReAct + 4 工具 `tools.py` + 線上 12 維 ML `cic_dataset.py` + ChromaDB RAG `rag_engine.py`）→ `guardrails.py`（物理層防藏毒脫敏 + 行為舉證制 CLI 護欄 + TTL 自動解封）→ `edge-router` 核心 `iptables` 執行 → 5 秒閉環療效驗收。

## 絕對不可違反的紅線
1. **全程繁體中文（台灣用語）**：UI、報告、`rag_docs/` 與回覆一律繁體中文；**嚴禁在介面、報告或註解中露出 `qwen` 字樣**（引擎名稱統一顯示 `NMLab 本地模型`）。
2. **零原始封包文字外洩**：`tools.inspect_packet_features()` 必須透過 `guardrails.py` 剝離所有封包原始字串，僅傳純統計特徵與布林告警給 LLM。
3. **護欄紅線**：嚴禁封鎖核心節點（`.1`, `.10`, `.11`, `.12`, `.20`, `.30`）、CIDR 必須 `>= /28`、國內電信網段（`.101`–`.105`）嚴禁連坐封鎖，僅允許對經行為舉證之境內 ORB 肉雞執行單點 `/32` `DROP`。
4. **安全重放與介面規範**：禁止使用 `SOCK_RAW`；維持亮色系極簡 UI（`#F4F7FB` + `#FFFFFF`）；`app.py` 動態 HTML 組裝為無空白行單行字串防 Markdown 破版；`topology_viz.py` 禁止對 JS 範本使用 Python f-string。
5. **Git 機密隔離**：絕對禁止提交 `.env`、`nmlab_chat.py` 與 `CIC-DDoS2019/*.csv`（已排除 `TFTP.csv`）。

## 修改後必跑驗證
```bash
docker compose up --build -d brain
docker exec brain python -c "import py_compile, glob; [py_compile.compile(p, doraise=True) for p in sorted(glob.glob('/app/*.py'))]; print('ALL_OK')"
docker exec brain python -c "from streamlit.testing.v1 import AppTest; at = AppTest.from_file('/app/app.py', default_timeout=20); at.run(); assert len(at.exception) == 0; print('APPTEST_OK')"
```
