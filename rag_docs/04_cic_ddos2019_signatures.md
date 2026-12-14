# UNB CIC-DDoS2019 真實資料集多型態攻擊特徵指紋與防禦規範 (編號：TI-CIC-2019-REAL)

## 1. 本地掛載之官方真實資料集概覽
- **官方來源**：Canadian Institute for Cybersecurity (UNB) — CIC-DDoS2019 (`https://www.unb.ca/cic/datasets/ddos-2019.html`)
- **實體掛載路徑**：`/app/CIC-DDoS2019`（共 10 個精選官方 88 維 `CICFlowMeter` 原始 CSV 檔案，總容量約 `12.4 GB`），包含：
  `DrDoS_DNS.csv`、`DrDoS_LDAP.csv`、`DrDoS_MSSQL.csv`、`DrDoS_NetBIOS.csv`、`DrDoS_NTP.csv`、`DrDoS_SNMP.csv`、`DrDoS_SSDP.csv`、`DrDoS_UDP.csv`、`Syn.csv`、`UDPLag.csv`（內含 `UDP-lag`、`WebDDoS` 與 `BENIGN`）。

---

## 2. 真實 88 維 CICFlowMeter 兩大攻擊體系特徵指紋對照表

### 第一大類：反射放大式攻擊（Reflection-based DDoS — 8 種真實攻擊型態）
共同統計特徵：`Protocol = 17 (UDP)`、`Inbound = 1`、`Total Backward Packets = 0`（單向湧入無反向回應），且原始 CSV 常出現 `Flow Duration = 0~3 us`、`Flow Bytes/s = Infinity`：

| 真實標籤 (`Label`) | 來源檔案 | 真實 `Fwd Packet Length Mean` | 攻擊機理與針對性邊界防禦策略 |
| :--- | :--- | :--- | :--- |
| `DrDoS_DNS` | `DrDoS_DNS.csv` | **`~1,472 Bytes`** | DNS ANY/TXT 巨型回應反射放大，瞬間飽和 `10 Mbps` 專線；立即對高危來源子網段（`>= /28`）執行 `-j DROP` |
| `DrDoS_SNMP` | `DrDoS_SNMP.csv` | **`~1,424 Bytes`** | SNMP `GetBulkRequest` 反射放大洪水；於邊界對高危來源子網段執行 `-j DROP` |
| `DrDoS_LDAP` | `DrDoS_LDAP.csv` | **`~1,328 ~ 1,472 Bytes`** | CLDAP 目錄查詢反射放大（46~55 倍放大率）；於邊界對高危來源子網段執行 `-j DROP` |
| `DrDoS_NTP` | `DrDoS_NTP.csv` | **`~440 Bytes`** | NTP `monlist` 反射放大，單流連續爆發 `50~200+` 封包；於邊界執行來源子網段 `-j DROP` |
| `DrDoS_MSSQL` | `DrDoS_MSSQL.csv` | **`~427 Bytes`** | SQL Server MC-SQLR 探索反射放大；於邊界對高危來源子網段執行 `-j DROP` |
| `DrDoS_SSDP` | `DrDoS_SSDP.csv` | **`~383 Bytes`** | UPnP SSDP 智慧聯網設備探索反射洪水；於邊界對高危來源子網段執行 `-j DROP` |
| `DrDoS_UDP` | `DrDoS_UDP.csv` | **`~330 ~ 380 Bytes`** | 具封包長度微幅變異之 UDP 反射洪水；於邊界執行來源子網段 `-j DROP` |
| `DrDoS_NetBIOS` | `DrDoS_NetBIOS.csv` | **`~229 Bytes`** | NetBIOS 名稱解析反射洪水；於邊界對高危來源子網段執行 `-j DROP` |

---

### 第二大類：協定弱點與資源耗盡式攻擊（Exploitation-based DDoS — 3 種真實攻擊型態）

| 真實標籤 (`Label`) | 來源檔案 | 關鍵真實統計指紋 | 攻擊機理與針對性邊界防禦策略 |
| :--- | :--- | :--- | :--- |
| `Syn` | `Syn.csv` | `Protocol = 6 (TCP)`、**`Fwd Packet Length Mean = 0.0 Bytes`（純 TCP Header 無負載）**、高 `Flow Packets/s` | TCP 半開連線狀態表耗盡洪水；部署 `iptables -I AIOPS_MITIGATION -s <CIDR> -p tcp --dport 8000 -m connlimit --connlimit-above 8 -j DROP` 並阻斷惡意子網段 |
| `UDP-lag` | `UDPLag.csv` | 混合 UDP 大封包突發與 TCP 零負載延遲探測流，製造佇列抖動（Bufferbloat）使 RTT 飆升 | 於邊界對高危來源子網段執行 `-j DROP`，立即消除佇列延遲抖動 |
| `WebDDoS` | `UDPLag.csv` | `Protocol = 6 (TCP)`、高 `missing_cookie_ratio`、同質 HTTP 請求引發後端 `HTTP 503` | 針對高危來源子網段（`>= /28`）下達 `-p tcp --dport 8000 -j DROP` 精準攔截 |

---

### 第三類：正常搶票人潮（`BENIGN`）與混合夾擊情境（`MIXED_FLASH_AND_DDOS`）
1. **純搶票人潮 (`BENIGN`)**：來源為國內三大電信 ISP（`172.28.0.101~105`）、具合法 Cookie，**嚴禁 `-j DROP` 封鎖**，僅採 `hashlimit`（`30/sec`）公平限速確保零誤報（`FPR = 0%`）。
2. **搶票尖峰遭遇境外 DDoS 夾擊 (`MIXED_FLASH_AND_DDOS`)**：當國內電信網段（`.101~105`）與境外高危黑名單（`.110~120`）**同時出現**時，必須實施**精準外科手術式分流防禦**——僅對境外惡意子網段（`>= /28`）下達 `-j DROP`，對國內搶票網段絕不封鎖（可附掛溫和 `hashlimit 30/sec` 或直接放行），讓合法民眾持續順利購票。
