# AGENTS.md — 專案架構與 AI 開發協作總覽（Codex / Claude Code / Cursor / Antigravity）

> 本文件專為協助組員與 AI 編程助理（OpenAI Codex、Claude Code、Cursor 等）**在 1 分鐘內掌握全系統架構、網路資料平面、安全紅線與修改驗證流程**而撰寫。修改任何程式碼前請務必先閱讀本文件。

---

## 1. 專案目標與核心設計

本專案為 **「結合虛擬網路仿真與 AI 助理的自動化 DDoS 防禦系統」**，針對台灣關鍵基礎設施（公共運輸暨民生訂票入口網）與真實 **UNB CIC-DDoS2019** 多型態攻擊，實作一套**雙層閉環（Observe → Decide → Act → Verify → Escalate）**的 AIOps 主權防禦原型：

- **第一層（資料平面，`edge-router`）**：使用真實 Linux `tc`（HTB + TBF，支援平時 `10 Mbps` 與海纜受損降載 `3 Mbps` 熱切換）、`iptables` 計數與阻斷鏈、雙軌 `tshark` 擷取（L4 UDP/TCP + L7 HTTP），並於告警當下自動側錄 Wireshark `.pcap` 封包檔。
- **第二層（認知決策平面，`brain`）**：觸發告警後，透過 4 項唯讀工具取得 **Per-IP 行為畫像**、**純本地 12 維實體流 ML 模型預測**（零 IP/國籍特徵）與 **ChromaDB RAG 知識庫**（官方搶票排程、NICS/TWCERT 國安情資、Volt/Flax Typhoon 境內 ORB 跳板 SOP），交由 **NMLab 本地模型**（斷線自動無縫切換地端專家引擎）產出防禦策略，強制通過 **物理層防藏毒脫敏** 與 **行為舉證制 CLI 護欄** 後執行，並在 5 秒後自動進行閉環療效驗收與 TTL 自動解封。

---

## 2. 虛擬網路拓撲與容器角色（`172.28.0.0/24`）

所有服務定義於 `docker-compose.yml`（對應 Containerlab 檔 `topology.clab.yml`），透過 Docker 共享 Volume `/shared_state` 交換即時遙測與事件狀態：

| 容器名稱 | IP 位址 | 對外埠 / 內部 API | 職責說明 |
| :--- | :--- | :--- | :--- |
| `edge-router` | `172.28.0.10` | 內部 `:9000` | 邊界路由器（`NET_ADMIN`/`NET_RAW`）：轉發往 `172.28.0.20` 流量、動態 `tc` 10 Mbps ↔ 3 Mbps 限速、雙軌 `tshark`、`.pcap` 側錄、執行 `iptables` 防禦與 TTL 解封 |
| `legit-users` | `172.28.0.11` | 無 | 國內合法基準用戶（帶合法 Session Cookie），持續探測 `/api/tickets` 計算即時 **合法用戶 SLA (%)** 與 **RTT (ms)** |
| `traffic-sim` | `172.28.0.12` (+別名 `.101`–`.120`) | 內部 `:9001` | 流量重放引擎：`.101`–`.105` 模擬台灣電信民眾（或遭駭境內 ORB 肉雞 `.104`–`.105`）；`.110`–`.120` 模擬境外灰區跳板與殭屍網路 |
| `web-server` | `172.28.0.20` | 內部 `:8000` (TCP/UDP) | 模擬關鍵訂票服務（FastAPI `/api/tickets`, `/health`, `/reset_samples` + asyncio UDP discard sink），模擬連線佇列飽和與真實 HTTP 503 |
| `brain` | `172.28.0.30` | 對外 `8501:8501`、`9002:9002` | 背景 `agent.py --daemon`（`:9002`）＋ 前台 Streamlit 戰情室（`:8501`） |

### 關鍵資料平面細節（修改網路邏輯必讀）
1. **`iptables` FORWARD 子鏈掛載順序（不可顛倒）**：
   `1. AIOPS_RAW_IN`（入向總流量計數） → `2. AIOPS_MITIGATION`（AI 下發之 DROP / hashlimit / connlimit 規則） → `3. AIOPS_TELEMETRY`（通過防禦後實際進入 `tc` 專線之淨轉發計數）。
2. **Router-on-a-stick 防雙重計數**：
   所有容器在同一個 `172.28.0.0/24` Bridge，流量經 `edge-router` 轉發會進出 `eth0` 兩次；`monitor.py` 的 `tshark` 強制過濾 `ether src <eth0_mac>`，只計數通過防火牆實際轉發出的封包。
3. **共享狀態目錄 `/shared_state/` 主要檔案**：
   - `telemetry.json`：每秒更新的即時與 120 秒歷史遙測（含 `mbps`, `ingress_mbps`, `bandwidth_limit_mbps`, `link_mode`, `legit_sla_pct`, `active_rules`）
   - `simulator_status.json`：目前演練情境、`cic_subtype`、`wave_phase`、`domestic_flash_sla_pct`
   - `incident_state.json` / `incident_history.json` / `timeline_events.json`：AI 調查狀態、歷史稽核與攻防時間軸
   - `benchmark_results.json`：最新 8 情境三方案消融實測結果
   - `latest_attack_capture.pcap` / `pcap_meta.json`：最近一次真實封包側錄檔
   - `chroma_db/`：ChromaDB 向量知識庫持久化目錄（具備失效自動重建自癒機制）

---

## 3. 完整目錄與檔案職責地圖

```text
ddos-aiops-agent/
├── AGENTS.md                         # 本檔：Codex / Antigravity / Cursor 自動載入架構指南
├── CLAUDE.md                         # Claude Code 專用專案指令與核心紅線摘要
├── README.md                         # 繁體中文安裝、操作與展示說明
├── docker-compose.yml                # 5 容器一鍵啟動設定（已掛載 rag_docs 與 CIC-DDoS2019）
├── topology.clab.yml                 # Containerlab 對應拓撲定義
├── .env.example                      # 環境變數範本（實際金鑰放本地 .env，嚴禁進 Git）
├── docs/
│   └── literature_comparison_report.md  # 2019–2026 十篇論文量化對比與本系統七大架構優勢
├── rag_docs/                         # ChromaDB RAG 繁體中文知識庫（掛載至 /app/rag_docs）
│   ├── 01_event_schedules.md         # 官方搶票排程與零信任白名單聲明
│   ├── 02_threat_intel_asn.md        # 台灣 CI 國安情資（Volt/Flax Typhoon ORB、灰區跳板、海纜降載、主權 AI）
│   ├── 03_mitigation_runbooks.md     # 四大劇本 iptables SOP、行為舉證護欄紅線與 NICS 通報規範
│   └── 04_cic_ddos2019_signatures.md # CIC-DDoS2019 多型態協定與特徵指紋手冊
├── docker/
│   ├── edge-router/monitor.py        # L1 監控、tc 10M↔3M 動態切換、雙軌 tshark、iptables 執行、/link_profile、/capture_pcap
│   ├── web-server/server.py          # FastAPI 模擬網站 + UDP sink + SYN 擁塞模擬 + /reset_samples
│   └── traffic-sim/simulator.py      # 合法探測器 + 多情境真實 L4/L7 重放（含 Multi-Wave、境內 ORB、Spoofed-UA、繁簡藏毒）
└── brain/
    ├── app.py                        # Streamlit 亮色極簡戰情室（每秒 fragment 同步標頭、KPI、純淨折線圖＋單行時間軸、決策區、問答區、分析分頁）
    ├── topology_viz.py               # 60fps Canvas + SVG 雙層即時封包粒子流拓撲（輪詢 :9002/topology_snapshot）
    ├── agent.py                      # ReAct AI Agent、NMLab 本地模型連線、5s 閉環驗收、NICS/ISAC 報告匯出、:9002 FastAPI daemon
    ├── tools.py                      # 四大唯讀工具（get_traffic_sources / inspect_packet_features / query_internal_rag / check_ip_blacklist_and_asn）與 ASN 情資表
    ├── guardrails.py                 # 物理層防藏毒脫敏 + Per-IP 行為畫像 + 行為舉證制 CLI 驗證器 + TTL 自動解封管理器
    ├── cic_dataset.py                # 88 維 CIC-DDoS2019 評測引擎 + OnlineCICFlowClassifier（12 維即時實體流 ML）
    ├── rag_engine.py                 # 離線 384 維繁中資安向量嵌入 + ChromaDB 持久化與失效自癒重連
    └── benchmark.py                  # 三方案實測消融（無防禦 vs 靜態封鎖 vs 本系統）＋ 8 情境（含海纜 3 Mbps 降載）＋ .md/.csv 匯出
```

### 內部 HTTP API 端點速查
- **`edge-router` (`http://172.28.0.10:9000`)**：`GET /telemetry`、`GET /conntrack_sources`、`GET /packet_samples`、`GET /capture_pcap`、`POST /mitigate`、`POST /remove_rule`、`POST /link_profile`、`POST /reset`
- **`traffic-sim` (`http://172.28.0.12:9001`)**：`GET /status`、`POST /scenario`
- **`web-server` (`http://172.28.0.20:8000`)**：`GET|POST /api/tickets`、`GET /health`、`POST /reset_samples`
- **`brain` daemon (`http://127.0.0.1:9002` / 對外 `localhost:9002`)**：`GET /topology_snapshot`、`GET /incident`、`POST /alert`、`POST /approve`、`POST /reset_incident`、`POST /chat`

---

## 4. 常見修改任務導引（Task-to-File Playbook）

| 你想修改的需求 | 需要修改的檔案與關鍵位置 |
| :--- | :--- |
| **新增一種攻擊或演練情境** | 1. `docker/traffic-sim/simulator.py`（新增 worker 與 `/scenario` 分支）<br/>2. `brain/app.py`（更新 `CORE_DEMO_SCENARIOS` 或 `EXTENDED_CIC_ATTACKS` 與 `format_active_scenario_badge`）<br/>3. `brain/topology_viz.py`（更新節點標題與粒子顏色判斷）<br/>4. 視需要補入 `brain/benchmark.py` 的 `live_scenarios` |
| **調整 AI 推理邏輯、報告格式或 LLM 設定** | `brain/agent.py`（`SYSTEM_PROMPT_ZH`、`detect_active_llm_backend`、`_build_deterministic_decision`、`build_incident_markdown_export`） |
| **修改防藏毒規則、Per-IP 風險評分或防火牆護欄** | `brain/guardrails.py`（`PROMPT_INJECTION_RULES`、`sanitize_and_extract_packet_features`、`validate_mitigation_commands`） |
| **擴充威脅情資或防禦 SOP 知識庫** | 編輯 `rag_docs/*.md`（並可視需要於 `brain/rag_engine.py` 的 `DOMAIN_KEYWORDS` 補充關鍵詞）；`rag_docs` 已掛載，重建或觸發查詢會自動更新 |
| **微調海纜降載門檻或 `tc` 佇列參數** | `docker/edge-router/monitor.py`（`setup_tc_shaping`、`telemetry_monitor_loop`、`/link_profile`） |
| **調整戰情室版面、圖表或按鈕** | `brain/app.py` 與 `brain/topology_viz.py` |

---

## 5. 不可違反的專案鐵律與避坑清單（Critical Invariants）

1. **語言與模型名稱規範（重要）**：
   - 所有 UI、RAG 文件、報告、註解說明一律使用**繁體中文（台灣習慣用語）**。
   - **禁止於 UI、報告、程式碼註解或文件露出 `qwen` 字樣**；台大 NMLab 引擎顯示名稱一律統一為 **`NMLab 本地模型`**（底層仍由 `.env` 的 `NMLAB_MODEL` 參數連線）。
2. **安全與合規程式碼邊界**：
   - **嚴禁撰寫 `SOCK_RAW` / `IP_HDRINCL` 封包偽造程式碼**；`simulator.py` 必須只使用標準 OS socket（`SOCK_DGRAM`、`SOCK_STREAM`）與 `aiohttp`，並保留 `verify_lab_target_safety` 鎖死 `172.28.0.0/24`。
   - **物理層脫敏不可破壞**：`tools.inspect_packet_features()` 絕對不可把原始 HTTP Header / URI / User-Agent 字串傳給 LLM，只可回傳純數值特徵與布林告警。
   - **護欄紅線不可放寬**：嚴禁封鎖核心資產（`.1`, `.10`, `.11`, `.12`, `.20`, `.30`）、嚴禁 `CIDR < /28`、嚴禁對國內電信網段 `.101`–`.105` 下達非 `/32` 連坐 `DROP`（`/32` 亦須具備 `verified_malicious_ips` 行為舉證）。
3. **UI 與前端防踩坑**：
   - 維持 **亮色極簡企業風格**（`#F4F7FB` 背景 + `#FFFFFF` 卡片），不改回暗黑模式、不在 Plotly 折線圖內畫 `add_vline` / 懸浮字框（時間軸維持在圖表下方單行 `.tl-ribbon`）。
   - `app.py` 呼叫 `st.markdown(..., unsafe_allow_html=True)` 組合動態 HTML 時，**禁止在多行 f-string 中插入可能為空字串的變數行**（空白行會觸發 CommonMark 提前中斷 HTML 區塊導致破版），一律組裝成無空行單行字串。
   - `topology_viz.py` 的 HTML/JS 範本**禁止改用 Python f-string**（避免與 JS `${...}` 衝突導致 `SyntaxError`），維持普通字串搭配 `.replace(...)`。
4. **並發與資料平面防踩坑**：
   - `traffic-sim` 的高頻 L4 UDP/TCP 發包須保留於獨立 `threading.Thread`（以 `stop_event` 控制），不可放進 `asyncio` event loop 避免阻塞 FastAPI `/scenario` 回應。
   - `agent.py` 的 `POST /chat` 必須為同步 `def`（由 FastAPI 自動派至 threadpool），避免長推論阻塞 `/topology_snapshot`。
   - `benchmark.py` 切換情境時必須保留 `idle → sleep(0.9s) → /reset` 排空時序，避免飛行中舊封包污染下一情境。
5. **資料集與 Git 敏感檔紅線**：
   - **絕不可將 `.env`、`nmlab_chat.py` 或 `CIC-DDoS2019/*.csv`（20+ GB）提交至 Git**。
   - `TFTP.csv` 體積過大已明確排除，切勿重新加入。

---

## 6. 建置與修改後必跑驗證清單

修改完程式碼後，請依序執行以下指令確認零回歸：

```bash
# 1. 重建並重啟受影響服務（例如只改 brain 則加 brain 加速）
docker compose up --build -d

# 2. 驗證 brain 內所有 Python 模組語法正確
docker exec brain python -c "import py_compile, glob; [py_compile.compile(p, doraise=True) for p in sorted(glob.glob('/app/*.py'))]; print('ALL_OK')"

# 3. 驗證 Streamlit 頁面完整渲染零例外（捕捉執行期 NameError / Widget 衝突）
docker exec brain python -c "from streamlit.testing.v1 import AppTest; at = AppTest.from_file('/app/app.py', default_timeout=20); at.run(); assert len(at.exception) == 0, [str(e.value) for e in at.exception]; print('APPTEST_OK')"

# 4. 驗證服務健康端點
curl -s http://localhost:8501/_stcore/health
curl -s http://localhost:9002/topology_snapshot

# 5. （修改偵測／護欄／重放邏輯後）執行 8 情境真實虛擬網路消融評測
docker exec brain python /app/benchmark.py --rounds 1
```
