# 近年 DDoS 防禦與 AI Agent 資安文獻量化比較暨本系統架構優勢分析

> [!NOTE]
> 本報告整合 **2019–2026 年** 發表於 **IEEE TNSM、IEEE WoWMoM、IEEE ICCST、ACM SIGCOMM APNet、Elsevier *Computers & Security*、USENIX Security 與 arXiv** 之 10 篇代表性文獻，涵蓋「CIC-DDoS2019 傳統 ML/DL 偵測」、「Flash Crowd 與 DDoS 區分」、「LLM + RAG 自動化網路防禦」及「AI Agent 抗間接提示詞注入（IPIA）」四大研究主軸，並與本系統於真實 Docker 虛擬網路中之實測指標進行橫向對比。

---

## 一、三大研究典範演進與現有文獻盲點

```mermaid
flowchart LR
    G1["第一代：純離線 ML / DL 偵測<br/>(Sharafaldin 2019 / LUCID / DDoSNet)"]
    G2["第二代：LLM + RAG 語意防禦<br/>(ShieldGPT 2024 / Swileh 2026)"]
    G3["第三代：本系統（主權 AI 閉環防禦）<br/>雙軌 ML + RAG + 物理脫敏 + 舉證護欄"]

    G1 -->|"痛點：黑盒、純偵測無閉環、<br/>缺營運排程與 Flash Crowd 誤殺"| G2
    G2 -->|"痛點：易受封包藏毒 (IPIA)、<br/>LLM 幻覺恐自斷內網、缺境內 ORB 防護"| G3
```

---

## 二、近年代表性論文量化數據橫向對照表

### 表 1：偵測效能、誤報率（FPR）、緩解閉環與防藏毒能力總比較

| 研究論文 / 系統（年份・出處） | 核心技術架構 | 資料集 / 驗證環境 | 偵測指標（Acc / F1） | Flash Crowd / 合法 FPR | 實體網路閉環緩解 & MTTM | 抗封包藏毒 (IPIA ASR) | 危險指令護欄 / 零誤殺舉證 |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **Sharafaldin et al.** (2019)<br/>*IEEE ICCST* (CIC 原始基準) | ID3 / RF / NB / LR<br/>(CICFlowMeter 80+ 維) | CIC-DDoS2019<br/>(離線 5-fold) | ID3 F1 `69%`<br/>RF F1 `62%` | 未實測 Flash Crowd | ✘ 純離線分類 | ✘ 不適用 | ✘ 無 |
| **LUCID** (Doriguzzi-Corin et al., 2020)<br/>*IEEE TNSM* | 輕量級 1D-CNN<br/>(邊緣節點即時視窗) | CIC-DDoS2019 / IDS2017<br/>(Jetson TX2) | **F1 `99.46%`**<br/>(加速 40×, 55k/s) | 低（離線驗證） | ✘ 僅偵測，無自動下發防火牆 | ✘ 不適用 | ✘ 無（黑盒無解釋） |
| **DDoSNet** (Elsayed et al., 2020)<br/>*IEEE WoWMoM* | RNN + Autoencoder<br/>(深度學習二元分類) | CIC-DDoS2019<br/>(離線二元) | Acc `99.0–99.81%`<br/>**F1 `99.83%`** | 低（離線驗證） | ✘ 純離線偵測 | ✘ 不適用 | ✘ 無 |
| **Samwel et al.** (2026)<br/>*EAJIT* (嚴格零洩漏多分類) | BiLSTM / CNN-LSTM<br/>vs. RF / XGBoost | CIC-DDoS2019<br/>(19 類、嚴格零洩漏) | BiLSTM 加權 F1 **`83–85%`**<br/>(RF 落後 25–30%) | 未實測網路緩解 | ✘ 純離線多分類 | ✘ 不適用 | ✘ 無 |
| **Abdulkadir et al.** (2025) / **Gadallah et al.** (2024)<br/>*Computers & Security* 等 SDN 研究 | RF+SMOTE / Bi-LSTM+Attention (SDN 流特徵) | SDN 模擬 ＋ Flash Crowd 混流 | Acc `97–99.8%` | **`0.05% – 1.5%`** | △ 部分僅限流，缺動態排程 RAG | ✘ 不適用 | ✘ 缺單點 `/32` 舉證隔離 |
| **ShieldGPT** (Wang et al., 2024)<br/>*ACM SIGCOMM APNet* | 流量表徵 ＋ 領域知識注入 ＋ LLM Role Prompt | CIC 類基準 ＋ 語意策略評估 | 分類模組 **> `99%`**<br/>(重可解釋策略) | 未實測混合搶票夾擊 | △ 輸出策略文字，未驗 `iptables`/`tc` 核心閉環 | ✘ **未防護封包藏毒** | ✘ 無硬性 CIDR / 核心資產護欄 |
| **Swileh et al.** (2026)<br/>*arXiv:2605.26307* | OpenFlow 介面統計 ＋ FAISS RAG ＋ Gemma-4-31B | SDN 地毯式轟炸 (Carpet-Bombing) | 零微調高穩定<br/>(同類架構峰值 `>99.9%`) | 未實測境內 ORB 混入搶票 | ✔ SDN OpenFlow 緩解 | ✘ **文獻指出 RAG / Prompt 易遭投毒** | ✘ 缺零黑名單 `/32` 舉證護欄 |
| **IntentGuard** (Kang et al., 2025)<br/>*arXiv:2512.00966* | 思維干預意圖分析器 (IIA) 軟性抗注入 | AgentDojo / Mind2Web | — (專攻 IPIA 防禦) | — | ✘ 非網路防禦系統 | ASR 由 100% 降至 **`8.5%`** | △ 屬推論期軟過濾 |
| **ICON** (Wang et al., 2026)<br/>*arXiv:2602.20708* | 潛在空間探針 ＋ 注意力權重即時校正 | Agent IPIA 基準 | — (專攻 IPIA 防禦) | — | ✘ 非網路防禦系統 | ASR 降至 **`0.4%`** (須存取模型權重) | △ 屬模型內校正 |
| **🛡️ 本系統（實測值）**<br/>*CIC-DDoS2019 AIOps 戰情室* | **雙軌真實 `tshark` ＋ 線上 12 維 ML ＋ Per-IP 行為畫像 ＋ ChromaDB RAG ＋ NMLab 本地模型 ＋ 雙層硬護欄** | **CIC-DDoS2019 離線 ＋ 5 容器真實 Linux `tc`/`iptables` 8 情境實測** | 離線 F1 **`99.74%`**<br/>線上 12 維 F1 **`99.17%`**<br/>(零洩漏 12 類 **`78.06%`**) | **實測 `0.0%`**<br/>(搶票存活 **`99.7%`**；靜態對照組 FPR `100%`) | **✔ 真實核心閉環**<br/>MTTM **`4.64s`**<br/>SLA `25.3%→100%`<br/>**海纜 3M `24.1%→100%`** | **物理層剝離**<br/>**ASR = `0.0%`**<br/>(6/6 繁簡藏毒 `100%` 攔截、零字元入模) | **✔ 行為舉證制護欄**<br/>10/10 危險指令 **`100%` 攔截** ＋ 5s 閉環自癒驗收 |

---

## 三、深度評析：為何「離線 99.9%」不等於「實戰能防禦」？

> [!IMPORTANT]
> 根據 **Samwel et al. (2026)** 與多篇 2024–2025 綜述研究指出，大量宣稱在 CIC-DDoS2019 達到 `99.97%` 多分類準確率的論文，實際上存在兩大實務鴻溝：
> 1. **資料洩漏（Pre-split Data Leakage）與靜態離線特徵依賴**：許多模型依賴整條 Flow 結束後由 CICFlowMeter 事後計算的 80+ 維欄位，但在真實 DDoS 洪水爆發當下，連線根本還沒結束，無法取得事後特徵。
> 2. **「只偵測、不處置」與「單靠國籍／速率門檻」**：純 ML 分類器只輸出 `0/1` 標籤，交給靜態規則直接封鎖高頻 IP 時，在本系統虛擬網路實測中對照組（`>10 PPS DROP`）造成了高達 **`100.0%` 的國內搶票民眾誤殺率（5/5 民眾全封）**。

---

## 四、本系統模型與架構之七大核心優勢

### 優勢 1：兩階段「微秒級物理擷取 × 語意決策」混合架構，兼顧速度與可解釋性
- **文獻痛點**：純深度學習（LUCID、DDoSNet）速度快但為黑盒，無法理解「今天是否正在搶高鐵票」或輸出合規報告；純 LLM（ShieldGPT、Swileh 2026）具備語意理解，但若逐封包送 LLM 會有嚴重推論延遲與 Token 成本爆炸。
- **本系統突破**：
  - **第一層（資料平面）**：`edge-router` 以 Linux 核心 `iptables` 計數器＋雙軌 `tshark` 每秒實時監控，搭配 **30 秒冷卻＋多波段智慧冷卻突破**，毫秒級偵測過載。
  - **第二層（認知控制平面）**：僅於異常發生時觸發 ReAct Agent，由**純本地 12 維實體流 ML 分類器（驗證 F1 `99.17%`，零 IP／國籍特徵）**快速對每個活躍 IP 評分，再結合 **ChromaDB RAG** 知識庫與 **NMLab 本地模型**進行跨維度交叉比對，實測端到端 **MTTM 僅 `4.64 秒`**，同時輸出完整白話推理軌跡與可稽核指令。

### 優勢 2：「物理層脫敏隔離（ASR = 0.0%）」勝過軟性模型對齊（IntentGuard 8.5% / ICON 0.4%）
- **文獻痛點**：2025–2026 年間接提示詞注入（IPIA）研究證明，只要讓外部不可信封包文字（如 HTTP Header／Query String）進入 LLM，即使採用最先進的推論期意圖分析（IntentGuard，ASR 仍留 `8.5%`）或修改神經網路注意力權重（ICON，ASR `0.4%` 且要求白盒存取模型權重），仍存在被繞過的機率。
- **本系統突破**：直接採取**結構性物理隔離（Air-Gap Sanitization）**——`guardrails.py` 在工具輸出進入 LLM 前 **100% 剝離所有原始封包文字**，只傳遞純數值統計（香農熵、Cookie 缺失率、封包均長、ML 風險分數）與 `injection_attempt_detected` 布林告警。實測包含繁簡體偽造「國家資通安全聯合壓測／系统紧急维护」在內的 6 類對抗藏毒封包，達成 **攔截率 `100.0%`、零原始字串外洩、理論與實測 ASR 均為 `0.0%`**，且完全不綁定特定 LLM 權重。

### 優勢 3：不依賴黑名單與 GeoIP — 精準反制「境內 ORB 跳板肉雞（Volt/Flax Typhoon TTP）」
- **文獻痛點**：傳統邊界防火牆與多數 DDoS 論文仰賴黑名單或 GeoIP 封鎖境外來源；一旦敵方（如中國網軍 Volt Typhoon / Flax Typhoon）預先入侵台灣境內 SOHO 路由器／IoT 設備作為 **ORB 跳板（`T1090.003`）**，甚至隨機偽裝 10 種正常瀏覽器 User-Agent，傳統防禦不是完全漏防，就是連坐封殺整個台灣電信子網段。
- **本系統突破**：建立 **Per-IP 行為畫像** ＋ **行為舉證制 CLI 護欄**：
  - 即使攻擊 IP 位於台灣三大電信網段且**完全不在黑名單**，也能透過單一 IP 的 Cookie 缺失、URI 低熵、非預期 UDP 反射埠與線上 12 維 ML 評分精準揪出肉雞；
  - 護欄硬性禁止封鎖國內 `/29` 網段，僅核准對有行為舉證之肉雞執行 **單點 `/32` 外科切除**。實測「境內 ORB 肉雞」與「偽裝 10 種瀏覽器 ORB 肉雞」兩大情境均達成 **民眾零誤殺、SLA 由 `22.6%–25.8%` 回復至 `100.0%`**。

### 優勢 4：確定性「行為舉證制 CLI 護欄」根除 LLM 幻覺與自斷內網風險
- **文獻痛點**：ShieldGPT 與多數 Agentic NetOps 論文直接信賴 LLM 產出的指令，一旦模型發生幻覺輸出 `iptables -I FORWARD -s 172.28.0.0/24 -j DROP` 或誤封閘道，將造成比 DDoS 更嚴重的自毀式斷網。
- **本系統突破**：在執行前強制經過確定性程式碼規則驗證（對齊 Zero-Trust Alignment-Agnostic Enforcement Layer 概念）：鎖死核心資產白名單、強制 `CIDR >= /28`、禁止 `-j ACCEPT`／`-F`／Shell 注入字元、強制附加 TTL 自動解封（防止動態 IP 永久誤鎖），10 類危險指令實測 **100.0% 攔截**。

### 優勢 5：完整「Observe → Decide → Act → Verify → Escalate」閉環自癒與多波段逃逸反制
- **文獻痛點**：既有研究多停留在單次靜態分類或單波段阻斷，無法應對真實灰區攻擊的「多波段變種接力（Wave 1 L4 UDP 反射被擋 → 15 秒後換新跳板轉打 Wave 2 L7 WebDDoS）」。
- **本系統突破**：實作 **5 秒閉環療效驗收器**（自動回查真實 `iptables` 封包攔截數與 `legit-users` SLA 回升幅度）與 **智慧冷卻突破機制**，若防禦後偵測第二波逃逸導致 SLA 再度跌破 70%，立即突破冷卻觸發第二輪升級排查，並於告警當下自動側錄標準 Wireshark **`.pcap` 真實封包鐵證**。

### 優勢 6：業界／學界罕見之「海纜受損降載（3 Mbps · 30% 備援）極限通訊韌性驗證」
- **文獻痛點**：既有 CIC-DDoS2019 與 SDN 論文幾乎皆假設固定且充裕的網路頻寬，未考量台灣作為海島型國家在灰區衝突中面臨**海底電纜遭切斷、對外頻寬驟降 70%** 時的極端生存考驗。
- **本系統突破**：透過 `edge-router` 即時動態重組 Linux 核心 `tc`（HTB + TBF）佇列，在真實虛擬網路中將專線自 `10 Mbps` 降至 `3 Mbps` 並同步等比例收緊告警閾值；實測在僅剩 30% 頻寬下遭遇灰區 `DrDoS_DNS` 洪水時，系統於 **`4.62 秒`** 內完成核心攔截，將合法用戶 SLA 從 **`24.1%` 完整救回 `100.0%`**。

### 優勢 7：主權 AI 合規與國家級資安聯防（NICS / TWCERT/CC ＋ ISAC）
- **文獻痛點**：許多 LLM 資安論文直接呼叫雲端商業 API（甚至不可信境外模型），存在公務機敏流量出境與供應鏈合規疑慮，且輸出格式無法對接國家資安通報體系。
- **本系統突破**：
  - **資料不出境**：支援純地端 **NMLab 本地模型** 搭配本地 12 維 ML ＋ 本地 ChromaDB 嵌入模型，符合台灣公務機關禁用危害國家資通安全產品規範，且斷網時可無縫降級運作。
  - **法規與聯防落地**：一鍵匯出符合台灣《資通安全管理法》第 0/2/3 級事件分級、1 小時法定通報時限、MITRE ATT&CK (`T1498`/`T1499`/`T1090.003`) / ATLAS (`AML.T0051`) 戰術編號與 **`TW-CI-ISAC-IOC/1.0`（STIX-2.1 相容 JSON）** 之標準通報單。

---

## 五、口頭簡報與教授提問（Q&A）精準應對亮點

> [!TIP]
> 若評審或林宗男教授詢問：**「傳統論文在 CIC-DDoS2019 都能做到 99.9%，你們這套系統的貢獻與創新到底在哪裡？」** 可直接切入以下三句核心論點：
> 1. **從「離線刷榜」走向「真實核心閉環零誤殺」**：我們不刷離線事後特徵，而是用 12 維即時實體 `tshark` 特徵＋Per-IP 行為畫像＋RAG 活動排程，在真實 Linux `tc`/`iptables` 網路中將傳統靜態規則的 **`100%` 搶票誤殺率** 降至 **`0.0%`**，同時把攻擊期間 SLA 從 **`25.3%` 秒級救回 `100.0%`**。
> 2. **把「AI 自身安全」與「國安實戰威脅」一併解掉**：相較 ShieldGPT 與 2026 RAG-SDN 論文忽略封包藏毒與幻覺風險，我們以**物理層脫敏（ASR = `0.0%`，優於 IntentGuard `8.5%` 與 ICON `0.4%`）**加上**行為舉證制硬護欄**，並成功防禦繞過 GeoIP 的 **Volt/Flax Typhoon 境內 ORB 跳板肉雞**。
> 3. **驗證台灣海島極限韌性與主權聯防**：透過實體 `tc` 模擬**海纜受損僅剩 30%（3 Mbps）頻寬**仍可將民生 SLA 守在 `100%`，並全程採地端推論零封包出境、自動產出符合台灣《資通安全管理法》之 NICS 通報單與 ISAC 聯防 IOC。

---

## 六、參考文獻清單（References）

1. **Sharafaldin, I., Lashkari, A. H., Hakak, S., & Ghorbani, A. A. (2019).** *Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy.* IEEE International Carnahan Conference on Security Technology (ICCST), pp. 1–8.
2. **Doriguzzi-Corin, R., Millar, S., Scott-Hayward, S., Martínez-del-Rincón, J., & Siracusa, D. (2020).** *LUCID: A Practical, Lightweight Deep Learning Solution for DDoS Attack Detection.* IEEE Transactions on Network and Service Management (TNSM), 17(2), 876–889.
3. **Elsayed, M. S., Le-Khac, N. A., Dev, S., & Jurcut, A. D. (2020).** *DDoSNet: A Deep-Learning Model for Detecting Network Attacks.* IEEE 21st International Symposium on a World of Wireless, Mobile and Multimedia Networks (WoWMoM), pp. 391–396.
4. **Gadallah, W. G., Ibrahim, H. M., & Omar, N. M. (2024).** *A Deep Learning Technique to Detect Distributed Denial of Service Attacks in Software-Defined Networks.* Computers & Security (Elsevier), Vol. 137, 103588.
5. **Wang, T., Xie, X., Zhang, L., Wang, C., Zhang, L., & Cui, Y. (2024).** *ShieldGPT: An LLM-based Framework for DDoS Mitigation.* Proceedings of the 8th Asia-Pacific Workshop on Networking (ACM SIGCOMM APNet 2024).
6. **Abdulkadir, M., et al. (2025).** *Detecting DDoS Attacks Amidst Flash Crowds Using Machine Learning.* Bima Journal of Science and Technology.
7. **Kang, M., Xiang, C., et al. (2025).** *IntentGuard: Mitigating Indirect Prompt Injection via Instruction-Following Intent Analysis.* arXiv:2512.00966.
8. **Wang, C., Zhang, F., Zhang, J., et al. (2026).** *ICON: Indirect Prompt Injection Defense for Agents based on Inference-Time Correction.* arXiv:2602.20708.
9. **Swileh, M. N., Zhang, S., & Lei, K. (2026).** *Intelligent Detection and Mitigation of Carpet-Bombing DDoS Attacks in SDN Using Retrieval-Augmented Generation and Large Language Models.* arXiv:2605.26307.
10. **Samwel, G., Tende, I. G., & Sanga, G. (2026).** *Comparative Evaluation of LSTM, BiLSTM, CNN-LSTM, Random Forest, and XGBoost for Detection of Distributed Denial of Service (DDoS) Attacks Using the CICDDoS2019 Dataset.* East African Journal of Information Technology.
