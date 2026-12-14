# CIC-DDoS2019 原始資料集放置區（選用）

由於 UNB 官方 [CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html) 原始 CSV 檔案總計超過 12 GB（不含 `TFTP.csv`），因此所有 `.csv` 檔案皆由 `.gitignore` 排除，不會上傳至 GitHub。

## 組員快速啟動方式

- **直接啟動（免下載大檔）**：本專案已隨附經過真實抽樣的 [`datasets/cic_ddos2019_sample.csv`](../datasets/cic_ddos2019_sample.csv)（2,340 筆 100% 真實 88 欄位流紀錄，涵蓋 12 類攻擊與正常流量），直接執行 `docker compose up --build -d` 即可完整操作所有情境與評測。
- **使用完整原始大檔（選用）**：若需要從數千萬筆原始資料重新抽樣，請將官方解壓後的 `.csv` 檔案（如 `DrDoS_DNS.csv`、`DrDoS_LDAP.csv`、`DrDoS_MSSQL.csv`、`DrDoS_NetBIOS.csv`、`DrDoS_NTP.csv`、`DrDoS_SNMP.csv`、`DrDoS_SSDP.csv`、`DrDoS_UDP.csv`、`Syn.csv`、`UDPLag.csv`，無需放入 `TFTP.csv`）直接放在此資料夾即可，系統會自動偵測並啟用高速隨機抽樣。
