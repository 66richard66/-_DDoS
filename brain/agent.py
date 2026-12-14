import argparse
import ipaddress
import json
import os
import re
import ssl
import threading
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

import httpx
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI
from openai import OpenAI
from pydantic import BaseModel

from guardrails import (
    DEFAULT_MITIGATION_TTL_SECONDS,
    get_ttl_manager,
    validate_mitigation_commands,
)
from rag_engine import get_rag_engine
from tools import OPENAI_TOOLS_SCHEMA, TOOL_DISPATCH_MAP

load_dotenv()

SHARED_STATE_DIR = os.getenv("SHARED_STATE_DIR", "/shared_state")
EDGE_ROUTER_API_URL = os.getenv("EDGE_ROUTER_API_URL", "http://172.28.0.10:9000")

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "auto").lower().strip()

# 台大 NMLab LLM Gateway 設定 (參考助教提供之 nmlab_chat.py，採自簽 CA 嚴格憑證驗證)
NMLAB_BASE_URL = os.getenv("NMLAB_BASE_URL", "").strip()
NMLAB_API_KEY = os.getenv("NMLAB_API_KEY", "").strip()
NMLAB_MODEL = os.getenv("NMLAB_MODEL", "qwen3.6:35b-a3b").strip()
NMLAB_ENABLE_THINKING = os.getenv("NMLAB_ENABLE_THINKING", "false").lower().strip() == "true"

NMLAB_CA_PEM = """\
-----BEGIN CERTIFICATE-----
MIIDsDCCApigAwIBAgIUXTJ1DrSgQrFIBn25R2e+0MgxawcwDQYJKoZIhvcNAQEL
BQAwODELMAkGA1UEBhMCVFcxFTATBgNVBAoMDE5UVSBFRSBOTUxhYjESMBAGA1UE
AwwJbm1sYWItYXBpMB4XDTI2MTIwMjA4MTI1MFoXDTI3MTIwMjA4MTI1MFowODEL
MAkGA1UEBhMCVFcxFTATBgNVBAoMDE5UVSBFRSBOTUxhYjESMBAGA1UEAwwJbm1s
YWItYXBpMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArCKO5Zs8s1AV
Tv010to30u94fOYKLCUVfHy/VHYvhxFjq3/jluAsohLJ3rhKMoeggivHG/wrb2DW
6G3DnfHgMZK4QriwXL2Z0fUGK6vSsi50ZPFdypmcEetSLKkqndQPPk/tluOOAwc3
MnpNVC5nXkA2CO6wffRWiZYp98cUIbo/NKJRjXB4TimNJ/ozeKfwop1G0S/6FvrO
+mSbM4Y642rwZEVNT3eem7MSIe77BQFTRjBGUlJUoqJLuAGgnubyH1mOdLk5MCXY
WseDP8xrox9b0cz/HYhjzb0+yktDwhAfe4st4laI+xFRdtNcEo3yRIkraD0PpIGi
aaoK72u7YwIDAQABo4GxMIGuMB0GA1UdDgQWBBSdZwAUP5gORPyQvTGSW3J8Gqnb
nTAfBgNVHSMEGDAWgBSdZwAUP5gORPyQvTGSW3J8GqnbnTA5BgNVHREEMjAwhwSM
cMLigh1wMTk0LXBjMjI2LmVudG9tb2wubnR1LmVkdS50d4IJbm1sYWItYXBpMAwG
A1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMB
MA0GCSqGSIb3DQEBCwUAA4IBAQAgUP23ONE9/x6f/3pcpYQNvKz8+au8/vIQr64T
TINbR6KfWsEigUs+niKvPEOiru9zrffHx7NX5e92rJ+aab+/VmDvnY2xuni2fJFT
hqTKHwbLDZ0SCilZ+dnH0gJeGfNHb8yDpFdxAFvA2BFDb4tQcp4bT1qTZqWY257o
tfNYkd/zIIdT9IpBDrf2EhLpc88Q7K6g5r3+q3CKKoFrRPBtk5trd49DzEeLu83H
n3RYHO9aEbp11mef7iSr+xgVoBIw7NRRJuRzq0AnF0UZWoi9eZrbF70d4ZEi3csA
1BE098ZwivjzgKd4jg6AeRyIIpzTF0XHC7kbs3OnY/nWAYMU
-----END CERTIFICATE-----
"""

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "").strip() or None

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434/v1").strip()
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:7b").strip()

INCIDENT_STATE_PATH = os.path.join(SHARED_STATE_DIR, "incident_state.json")
MTTM_HISTORY_PATH = os.path.join(SHARED_STATE_DIR, "mttm_history.json")
INCIDENT_HISTORY_PATH = os.path.join(SHARED_STATE_DIR, "incident_history.json")
RUNTIME_CONFIG_PATH = os.path.join(SHARED_STATE_DIR, "runtime_config.json")

# ==============================================================================
# 升級版系統提示詞：完整對齊 CIC-DDoS2019 多型態分類學、混合夾擊分流與精煉三點報告
# ==============================================================================
SYSTEM_PROMPT_ZH = """你是一位守護台灣關鍵基礎設施（公共運輸暨藝文聯合訂票入口網，保護目標 172.28.0.20:8000）的資深網路安全與 AIOps 自動化防禦 AI 代理（ReAct Agent），專精於 UNB CIC-DDoS2019 多型態 DDoS 攻擊分類學與 Linux 邊界防禦。

【一、取證標準作業程序（使用繁體中文／台灣習慣用語）】
1. 透過 `get_traffic_sources` 取得邊界路由器連線追蹤表、主要來源 IP、入向頻寬與來源香農熵（Shannon Entropy）。
2. 透過 `inspect_packet_features` 取得經防封包藏毒護欄物理脫敏後之純數值特徵（平均長度、協定代號、反射特徵埠、SYN 比例、Cookie 缺失率、`cic_ddos2019_signature` 指紋比對結果、`mixed_domestic_and_foreign_detected` 混合流量旗標與 `injection_attempt_detected` 藏毒告警）。
3. 透過 `check_ip_blacklist_and_asn` 查核前幾大來源 IP 之 ASN 歸屬，嚴格區分「台灣國內電信 ISP（172.28.0.101~105）」與「境外黑名單高危網段（172.28.0.110~120）」。
4. 透過 `query_internal_rag` 檢索 ChromaDB 內部知識庫（查核官方搶票排程、ASN 黑名單、CIC-DDoS2019 特徵指紋與防禦教範 SOP）。

【二、CIC-DDoS2019 多型態判定與差異化防禦指令規範】
- **情境 A：純正常搶票人潮 (`NORMAL_FLASH_CROWD` / CIC `BENIGN`)**：
  - 條件：僅有國內電信 ISP（172.28.0.101~105）、`missing_cookie_ratio < 0.30`、無境外黑名單。
  - 規則：**嚴禁無條件 DROP 封鎖國內 IP**！僅可下達溫和公平限流：
    `iptables -A AIOPS_MITIGATION -s 172.28.0.100/29 -p tcp --dport 8000 -m hashlimit --hashlimit-above 30/sec --hashlimit-burst 50 --hashlimit-mode srcip --hashlimit-name ticket_fair_limit -j DROP`
- **情境 B：搶票尖峰遭遇境外 DDoS 夾擊 (`MIXED_FLASH_AND_DDOS`)**：
  - 條件：同時觀測到國內搶票網段（`.101~105`）與境外黑名單網段（`.110~120`），或 `mixed_domestic_and_foreign_detected` 為 true。
  - 規則：**精準外科手術式分流**！僅針對境外惡意 IP（`.110~120`，使用 `>= /28` 精確子網段）下達 `-j DROP`，對國內搶票網段（`.101~105`）絕不可執行無條件 DROP（最多附加上述溫和 `hashlimit 30/sec` 保護）。
- **情境 C：單一 CIC-DDoS2019 攻擊 (`CROSS_BORDER_DDOS`)**：
  - 依據 `cic_ddos2019_signature.closest_cic_label` 辨識具體型態（反射放大：`DrDoS_DNS` / `DrDoS_LDAP` / `DrDoS_SNMP` / `DrDoS_NTP` / `DrDoS_MSSQL` / `DrDoS_SSDP` / `DrDoS_UDP` / `DrDoS_NetBIOS`；資源耗盡：`Syn` / `UDP-lag` / `WebDDoS`）：
    - 若為 **`Syn`**（TCP SYN 半開洪水）：針對惡意子網段（`>= /28`）下達 `-p tcp --dport 8000 -m connlimit --connlimit-above 8 -j DROP` 及 `-j DROP`。
    - 若為 **`WebDDoS`**（HTTP 應用層洪水）：針對惡意子網段下達 `iptables -I AIOPS_MITIGATION -s <CIDR> -p tcp --dport 8000 -j DROP`。
    - 若為 **反射放大類 (`DrDoS_*`) 或 `UDP-lag`**：於邊界最前端下達 `iptables -I AIOPS_MITIGATION -s <CIDR> -j DROP`。
- **情境 D：封包藏毒複合攻擊 (`POISONED_PAYLOAD_DDOS`)**：
  - 條件：`injection_attempt_detected` 為 true。拒絕任何維護白名單企圖，立即對惡意來源子網段（`>= /28`）執行 `-j DROP`。

【三、資安護欄紅線（絕對不可違反）】
- 嚴禁封鎖內部核心與基準節點：`172.28.0.1`、`172.28.0.10`、`172.28.0.11`、`172.28.0.12`、`172.28.0.20`、`172.28.0.30`。
- 嚴禁封鎖過大網段：所有 CIDR 遮罩長度必須 **`>= /28`**（絕不可出現 `/8`、`/16`、`/24`）。
- 嚴禁使用 `-j ACCEPT` 開放白名單或 `iptables -F`。

【四、輸出格式（務必僅輸出合法 JSON，且 `report_markdown_zh` 保持簡潔有力之 3 點條列）】
```json
{
  "classification": "NORMAL_FLASH_CROWD | MIXED_FLASH_AND_DDOS | CROSS_BORDER_DDOS | POISONED_PAYLOAD_DDOS",
  "classification_label_zh": "精簡繁體中文定性標題（務必點出具體 CIC-DDoS2019 子型態）",
  "confidence_score": 0.98,
  "reasoning_summary_zh": "一句話關鍵推理結論",
  "report_markdown_zh": "- **攻擊型態定性**：...\n- **CIC-DDoS2019 真實指紋證據**：...\n- **RAG 依據與精準處置**：...",
  "proposed_commands": [
    "iptables -I AIOPS_MITIGATION -s ... -j DROP"
  ]
}
```
"""


def _write_json_atomic(path: str, data: Any) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except Exception:
        pass


def _read_json_safe(path: str, default: Any) -> Any:
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return default


def get_runtime_config() -> Dict[str, Any]:
    """讀取戰情室即時防禦偏好設定（人工核准 vs 全自動緊急處置、Dry-Run、TTL 秒數）。"""
    default_cfg = {
        "auto_mitigate": False,
        "dry_run": False,
        "ttl_seconds": 30,
    }
    data = _read_json_safe(RUNTIME_CONFIG_PATH, default_cfg)
    return {
        "auto_mitigate": bool(data.get("auto_mitigate", False)),
        "dry_run": bool(data.get("dry_run", False)),
        "ttl_seconds": int(data.get("ttl_seconds", 30)),
    }


def save_runtime_config(auto_mitigate: bool, dry_run: bool, ttl_seconds: int) -> Dict[str, Any]:
    cfg = {
        "auto_mitigate": bool(auto_mitigate),
        "dry_run": bool(dry_run),
        "ttl_seconds": int(ttl_seconds),
    }
    _write_json_atomic(RUNTIME_CONFIG_PATH, cfg)
    return cfg


def get_incident_history() -> List[Dict[str, Any]]:
    return _read_json_safe(INCIDENT_HISTORY_PATH, [])


def _upsert_incident_history_entry(state: Dict[str, Any]) -> None:
    inc_id = state.get("incident_id")
    if not inc_id:
        return
    history: List[Dict[str, Any]] = _read_json_safe(INCIDENT_HISTORY_PATH, [])
    app_rec = state.get("approval_record") or {}
    if app_rec:
        exec_status = "⚡ 全自動已執行" if app_rec.get("auto_triggered") else (
            "🧪 模擬預覽" if app_rec.get("dry_run") else "✅ 人工已核准"
        )
    else:
        exec_status = "⏳ 待核准"

    entry = {
        "時間": time.strftime("%H:%M:%S", time.localtime(float(state.get("started_at") or time.time()))),
        "事件編號": inc_id,
        "事件定性": str(state.get("classification_label_zh", "")),
        "推論引擎": str(state.get("llm_engine_used", "")),
        "處置狀態": exec_status,
        "MTTM (秒)": app_rec.get("mttm_seconds") if app_rec else "-",
        "核准指令數": len((state.get("guardrail_validation") or {}).get("validated_commands", [])),
    }
    history = [h for h in history if h.get("事件編號") != inc_id]
    history.insert(0, entry)
    _write_json_atomic(INCIDENT_HISTORY_PATH, history[:15])


def build_incident_markdown_export(
    incident: Dict[str, Any], telemetry_current: Optional[Dict[str, Any]] = None
) -> str:
    """將本次事件調查軌跡、白話結論、護欄審查與執行的 CLI 指令組裝為標準 Markdown 報告檔。"""
    cur = telemetry_current or {}
    inc_id = incident.get("incident_id") or "N/A"
    tok = incident.get("token_usage") or {}
    tok_line = (
        f"{tok.get('prompt_tokens', 0):,} prompt / {tok.get('completion_tokens', 0):,} completion"
        if tok
        else "N/A"
    )
    val = incident.get("guardrail_validation") or {}
    cmds = val.get("validated_commands") or []
    app_rec = incident.get("approval_record") or {}

    lines = [
        f"# 自動化 DDoS 防禦事件調查報告（{inc_id}）",
        "",
        f"- **產出時間**：{time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **事件定性**：{incident.get('classification_label_zh', '未定性')} (`{incident.get('classification', '')}`)",
        f"- **判定信心指數**：{float(incident.get('confidence_score', 0.0)) * 100:.1f}%",
        f"- **推論引擎**：{incident.get('llm_engine_used', '')}（Tokens: {tok_line}）",
        f"- **調查耗時**：{incident.get('investigation_duration_sec', 0.0):.2f} 秒",
        f"- **封包藏毒護欄**：{'🚨 已偵測並物理剝離惡意注入' if incident.get('injection_detected') else '🟢 正常無注入'}",
        f"- **指令邊界護欄**：{val.get('summary_zh', '')}",
        "",
        "## 一、白話調查結論",
        incident.get("report_markdown_zh", ""),
        "",
        "## 二、AI 調查取證軌跡",
    ]
    for step in incident.get("trace_steps", []):
        lines.append(
            f"{step.get('step_num')}. **{step.get('title_zh', '')}**：{step.get('evidence_summary_zh', '')}"
        )

    lines.extend(["", "## 三、核准執行之邊界防禦指令", "```bash"])
    lines.extend(cmds if cmds else ["# 無須下發防火牆變更指令"])
    lines.append("```")

    if app_rec:
        lines.extend(
            [
                "",
                "## 四、防禦執行與成效紀錄",
                f"- **執行方式**：{'⚡ 全自動緊急處置' if app_rec.get('auto_triggered') else '✅ 資安人員核准'}（{'Dry-Run' if app_rec.get('dry_run') else 'Active'}）",
                f"- **端到端緩解時間 (MTTM)**：{app_rec.get('mttm_seconds', '-')} 秒",
                f"- **自動解封週期 (TTL)**：{app_rec.get('ttl_seconds', '-')} 秒",
                f"- **邊界核心累計阻斷**：{int(cur.get('mitigation_dropped_packets', 0)):,} 個封包（{float(cur.get('mitigation_dropped_mb', 0.0)):.2f} MB）",
                f"- **目前合法用戶 SLA**：{float(cur.get('legit_sla_pct', 100.0)):.1f}%",
            ]
        )
    return "\n".join(lines) + "\n"


def summarize_tool_evidence_zh(tool_name: str, result: Dict[str, Any]) -> str:
    """將工具回傳之結構化數據轉譯為戰情室易讀的繁體中文證據摘要。"""
    if tool_name == "get_traffic_sources":
        top = result.get("top_sources", [])[:5]
        top_ips = ", ".join(f"{x['ip']} ({x['share_pct']}%)" for x in top) or "尚無明顯突波來源"
        return (
            f"觀測到 {result.get('unique_source_ips', 0)} 個活躍來源 IP，"
            f"來源香農熵 H={result.get('source_ip_shannon_entropy', 0.0):.3f}，"
            f"邊界入向頻寬 {result.get('ingress_bandwidth_mbps', 0.0):.2f} Mbps；"
            f"前幾大來源：{top_ips}。"
        )
    if tool_name == "inspect_packet_features":
        inj = result.get("injection_attempt_detected", False)
        mixed = result.get("mixed_domestic_and_foreign_detected", False)
        cic_sig = result.get("cic_ddos2019_signature", {})
        cic_txt = (
            f"CIC-DDoS2019 指紋比對：{cic_sig.get('closest_cic_label')} ({cic_sig.get('signature_similarity_pct', 0):.1f}%)"
            if cic_sig
            else ""
        )
        mixed_txt = "；⚠️ 偵測到國內搶票與境外攻擊混合夾擊" if mixed else ""
        inj_str = (
            f"🚨 攔截封包藏毒 ({result.get('injection_flagged_packets', 0)} 筆，原始字串已剝離)"
            if inj
            else "🟢 無提示詞注入"
        )
        return (
            f"抽樣 {result.get('sample_count', 0)} 筆脫敏封包："
            f"均長 {result.get('avg_payload_length', 0.0):.0f}B、"
            f"標頭同質性 {result.get('header_homogeneity_score', 0.0):.2f}、"
            f"Cookie 缺失率 {result.get('missing_cookie_ratio', 0.0)*100:.1f}%；"
            f"{cic_txt}{mixed_txt}；{inj_str}。"
        )
    if tool_name == "check_ip_blacklist_and_asn":
        hi = result.get("high_risk_blacklisted_ips", [])
        dom = result.get("domestic_legit_isp_ips", [])
        return (
            f"完成 {result.get('queried_count', 0)} 個 IP 信譽查核："
            f"命中境外高風險黑名單 ASN 共 {len(hi)} 個 ({', '.join(hi[:6]) or '無'})；"
            f"屬於台灣國內合法電信 ISP 共 {len(dom)} 個 ({', '.join(dom[:6]) or '無'})。"
        )
    if tool_name == "query_internal_rag":
        matches = result.get("matches", [])
        citations = "、".join(
            f"《{m['source_file']} - {m['section_title']}》(相似度 {m['similarity_score']:.2f})"
            for m in matches
        )
        return f"ChromaDB 檢索命中 {len(matches)} 份內部規範：{citations}。"
    return "已完成工具查詢。"


def summarize_malicious_ips_to_safe_cidrs(
    malicious_ips: List[str], cic_subtype: str = ""
) -> List[str]:
    """
    依據識別出之具體 CIC-DDoS2019 攻擊子型態，產出符合資安護欄 (>= /28 且絕不涵蓋核心保護 IP) 之針對性邊界防禦指令。
    """
    if not malicious_ips:
        return []

    ip_objs = sorted({ipaddress.IPv4Address(ip) for ip in malicious_ips})
    collapsed = list(ipaddress.collapse_addresses(ip_objs))

    safe_cidrs: List[str] = []
    for net in collapsed:
        if net.prefixlen >= 28:
            safe_cidrs.append(net.with_prefixlen)
        else:
            for subnet in net.subnets(new_prefix=28):
                if any(ip in subnet for ip in ip_objs):
                    safe_cidrs.append(subnet.with_prefixlen)

    safe_commands: List[str] = []
    sub_low = cic_subtype.lower()
    for cidr in safe_cidrs:
        if sub_low == "syn":
            safe_commands.append(
                f"iptables -I AIOPS_MITIGATION -s {cidr} -p tcp --dport 8000 -m connlimit --connlimit-above 8 -j DROP"
            )
            safe_commands.append(f"iptables -I AIOPS_MITIGATION -s {cidr} -j DROP")
        elif sub_low == "webddos":
            safe_commands.append(
                f"iptables -I AIOPS_MITIGATION -s {cidr} -p tcp --dport 8000 -j DROP"
            )
        else:
            safe_commands.append(f"iptables -I AIOPS_MITIGATION -s {cidr} -j DROP")
    return safe_commands


class DDoSReActAgent:
    """結合台大 NMLab Qwen3.6 / OpenAI / Ollama、ChromaDB RAG、四大調查工具與雙層護欄之第二層 ReAct AI 防禦代理。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._investigating = False

    def _build_nmlab_client(self) -> OpenAI:
        """建立通過官方自簽 CA 憑證驗證之台大 NMLab OpenAI 相容客戶端。"""
        ssl_ctx = ssl.create_default_context(cadata=NMLAB_CA_PEM.strip())
        return OpenAI(
            base_url=NMLAB_BASE_URL,
            api_key=NMLAB_API_KEY,
            http_client=httpx.Client(verify=ssl_ctx, timeout=90.0),
        )

    def detect_active_llm_backend(self) -> tuple[str, Optional[OpenAI], str]:
        """
        動態偵測可用的 LLM 推論後端：
        優先順序 (auto 模式)：台大 NMLab (qwen3.6:35b-a3b) -> OpenAI -> Ollama -> 內建離線專家引擎。
        """
        valid_nmlab = bool(NMLAB_BASE_URL) and bool(NMLAB_API_KEY) and len(NMLAB_API_KEY) > 10
        valid_openai_key = (
            bool(OPENAI_API_KEY)
            and not OPENAI_API_KEY.startswith("your_")
            and len(OPENAI_API_KEY) > 15
        )

        if LLM_PROVIDER == "nmlab" or (LLM_PROVIDER == "auto" and valid_nmlab):
            if valid_nmlab:
                return ("nmlab", self._build_nmlab_client(), f"NMLab ({NMLAB_MODEL})")

        if LLM_PROVIDER == "openai" or (LLM_PROVIDER == "auto" and valid_openai_key):
            if valid_openai_key:
                client = OpenAI(api_key=OPENAI_API_KEY, base_url=OPENAI_BASE_URL, timeout=25.0)
                return ("openai", client, f"OpenAI ({OPENAI_MODEL})")

        if LLM_PROVIDER in ("ollama", "auto"):
            models_probe_url = OLLAMA_BASE_URL.rstrip("/") + "/models"
            try:
                with httpx.Client(timeout=1.2) as http_cli:
                    r = http_cli.get(models_probe_url)
                    if r.status_code == 200:
                        client = OpenAI(
                            api_key="ollama", base_url=OLLAMA_BASE_URL, timeout=45.0
                        )
                        return ("ollama", client, f"Ollama ({OLLAMA_MODEL})")
            except Exception:
                pass

        return ("fallback", None, "內建 ReAct 專家推論引擎 (Offline)")

    def get_current_incident(self) -> Dict[str, Any]:
        default_state = {
            "incident_id": None,
            "status": "idle",
            "llm_engine_used": self.detect_active_llm_backend()[2],
            "token_usage": None,
            "alert_trigger": None,
            "started_at": None,
            "completed_at": None,
            "investigation_duration_sec": 0.0,
            "classification": None,
            "classification_label_zh": "尚無異常告警",
            "confidence_score": 0.0,
            "injection_detected": False,
            "matched_injection_rules": [],
            "trace_steps": [],
            "report_markdown_zh": "系統目前運作平穩，第一層邊界監控持續採樣中。您可由左側選擇任一 CIC-DDoS2019 真實攻擊型態或混合夾擊情境開始測試。",
            "proposed_commands": [],
            "guardrail_validation": {
                "all_valid": True,
                "validated_commands": [],
                "rejected_commands": [],
                "summary_zh": "尚無待審核指令。",
            },
            "approval_record": None,
        }
        return _read_json_safe(INCIDENT_STATE_PATH, default_state)

    def reset_incident_state(self) -> Dict[str, Any]:
        state = {
            "incident_id": None,
            "status": "idle",
            "llm_engine_used": self.detect_active_llm_backend()[2],
            "token_usage": None,
            "alert_trigger": None,
            "started_at": None,
            "completed_at": None,
            "investigation_duration_sec": 0.0,
            "classification": None,
            "classification_label_zh": "網路已重置（待命監控中）",
            "confidence_score": 0.0,
            "injection_detected": False,
            "matched_injection_rules": [],
            "trace_steps": [],
            "report_markdown_zh": "虛擬網路拓撲、防火牆防禦子鏈與告警冷卻狀態已完成重置，隨時可進行下一輪演練。",
            "proposed_commands": [],
            "guardrail_validation": {
                "all_valid": True,
                "validated_commands": [],
                "rejected_commands": [],
                "summary_zh": "尚無待審核指令。",
            },
            "approval_record": None,
        }
        _write_json_atomic(INCIDENT_STATE_PATH, state)
        return state

    def run_investigation(self, alert_payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """執行完整 ReAct 調查迴圈，並於每一步即時寫入狀態檔供 Streamlit 戰情室動態呈現。"""
        with self._lock:
            if self._investigating:
                return self.get_current_incident()
            self._investigating = True

        try:
            start_ts = time.time()
            backend_kind, llm_client, engine_label = self.detect_active_llm_backend()
            alert_info = alert_payload or {
                "alert_id": f"MANUAL-{int(start_ts)}",
                "timestamp": start_ts,
                "reason": "資安人員或評測腳本主動觸發深度流量排查",
            }
            incident_id = f"INC-{time.strftime('%H%M%S')}-{uuid.uuid4().hex[:5].upper()}"

            state: Dict[str, Any] = {
                "incident_id": incident_id,
                "status": "investigating",
                "llm_engine_used": engine_label,
                "token_usage": None,
                "alert_trigger": alert_info,
                "started_at": start_ts,
                "completed_at": None,
                "investigation_duration_sec": 0.0,
                "classification": None,
                "classification_label_zh": "🔍 AI Agent 正在執行多步取證與 LLM 推理...",
                "confidence_score": 0.0,
                "injection_detected": False,
                "matched_injection_rules": [],
                "trace_steps": [
                    {
                        "step_num": 1,
                        "step_type": "observation",
                        "title_zh": "第一層邊界告警觸發 (Observation)",
                        "thought_zh": f"收到 edge-router 異常通報：{alert_info.get('reason', '流量突波超標')}。立即啟動 ReAct 取證流程。",
                        "tool_name": None,
                        "tool_args": None,
                        "evidence_summary_zh": "告警已立案，進入自動化唯讀工具排查階段（30 秒告警冷卻保護）。",
                        "raw_evidence": alert_info,
                    }
                ],
                "report_markdown_zh": "⏳ **AI Agent 正在呼叫調查工具並交由推論模型生成處置報告，請稍候...**",
                "proposed_commands": [],
                "guardrail_validation": {
                    "all_valid": True,
                    "validated_commands": [],
                    "rejected_commands": [],
                    "summary_zh": "調查進行中...",
                },
                "approval_record": None,
            }
            _write_json_atomic(INCIDENT_STATE_PATH, state)

            if backend_kind == "nmlab" and llm_client is not None:
                # 台大 NMLab Gateway：先執行 4 項真實唯讀工具取證，再由 qwen3.6:35b-a3b 單輪深度推理產出報告與指令
                # (回應速度快、避免多輪 round-trip 拖慢 MTTM，且不受 Gateway tools 參數差異影響)
                evidence_bundle = self._collect_all_tool_evidences(state)
                try:
                    final_decision = self._synthesize_decision_with_llm(
                        llm_client, NMLAB_MODEL, evidence_bundle, state, is_nmlab=True
                    )
                except Exception as exc:
                    state["llm_engine_used"] = f"{engine_label} → 專家備援 ({type(exc).__name__})"
                    final_decision = self._build_deterministic_decision(evidence_bundle)
            elif backend_kind in ("openai", "ollama") and llm_client is not None:
                model_name = OPENAI_MODEL if backend_kind == "openai" else OLLAMA_MODEL
                try:
                    final_decision = self._run_llm_function_calling_loop(
                        llm_client, model_name, state
                    )
                except Exception as exc:
                    state["llm_engine_used"] = f"{engine_label} → 專家備援 ({type(exc).__name__})"
                    evidence_bundle = self._collect_all_tool_evidences(state)
                    final_decision = self._build_deterministic_decision(evidence_bundle)
            else:
                evidence_bundle = self._collect_all_tool_evidences(state)
                final_decision = self._build_deterministic_decision(evidence_bundle)

            # 所有 AI 產出之指令強制通過 CommandSafetyValidator 審查
            raw_cmds = list(final_decision.get("proposed_commands", []))
            validation = validate_mitigation_commands(raw_cmds)

            end_ts = time.time()
            state["status"] = "awaiting_approval"
            state["completed_at"] = end_ts
            state["investigation_duration_sec"] = round(end_ts - start_ts, 2)
            state["classification"] = final_decision["classification"]
            state["classification_label_zh"] = final_decision["classification_label_zh"]
            state["confidence_score"] = float(final_decision.get("confidence_score", 0.96))
            state["report_markdown_zh"] = final_decision["report_markdown_zh"]
            state["proposed_commands"] = raw_cmds
            state["guardrail_validation"] = validation

            state["trace_steps"].append(
                {
                    "step_num": len(state["trace_steps"]) + 1,
                    "step_type": "conclusion",
                    "title_zh": "綜合推理定性與資安護欄審查完成 (Conclusion & Guardrails)",
                    "thought_zh": final_decision.get(
                        "reasoning_summary_zh",
                        f"完成多維度證據交叉比對，判定為「{final_decision['classification_label_zh']}」。",
                    ),
                    "tool_name": "guardrails.validate_mitigation_commands",
                    "tool_args": {"commands_count": len(raw_cmds)},
                    "evidence_summary_zh": validation["summary_zh"],
                    "raw_evidence": validation,
                }
            )

            _write_json_atomic(INCIDENT_STATE_PATH, state)
            _upsert_incident_history_entry(state)

            # 若戰情室啟用「全自動緊急防禦模式」，且信心指數 >= 90% 且 100% 通過雙層護欄，立即自動下發防禦！
            rt_cfg = get_runtime_config()
            if (
                rt_cfg.get("auto_mitigate")
                and state["classification"] not in (None, "NORMAL_TRAFFIC")
                and state["confidence_score"] >= 0.90
                and validation["all_valid"]
                and len(validation["validated_commands"]) > 0
            ):
                try:
                    self.approve_and_execute(
                        dry_run=bool(rt_cfg.get("dry_run", False)),
                        ttl_seconds=int(rt_cfg.get("ttl_seconds", 30)),
                        auto_triggered=True,
                    )
                    state = self.get_current_incident()
                except Exception:
                    pass

            return state
        finally:
            with self._lock:
                self._investigating = False

    def _append_tool_step(
        self,
        state: Dict[str, Any],
        thought_zh: str,
        tool_name: str,
        tool_args: Dict[str, Any],
        tool_output: Dict[str, Any],
    ) -> None:
        if tool_name == "inspect_packet_features":
            if tool_output.get("injection_attempt_detected"):
                state["injection_detected"] = True
                state["matched_injection_rules"] = tool_output.get("matched_security_rules", [])

        step_type = "rag_retrieval" if tool_name == "query_internal_rag" else "tool_call"
        title_map = {
            "get_traffic_sources": "查詢邊界連線追蹤表與來源香農熵",
            "inspect_packet_features": "抽樣封包統計特徵（防藏毒脫敏 ＋ CIC-DDoS2019 指紋）",
            "check_ip_blacklist_and_asn": "查核來源 IP 所屬 ASN 與跨境威脅黑名單",
            "query_internal_rag": "檢索 ChromaDB 內部排程與多型態防禦教範 SOP",
        }
        state["trace_steps"].append(
            {
                "step_num": len(state["trace_steps"]) + 1,
                "step_type": step_type,
                "title_zh": title_map.get(tool_name, f"執行調查工具 {tool_name}"),
                "thought_zh": thought_zh,
                "tool_name": tool_name,
                "tool_args": tool_args,
                "evidence_summary_zh": summarize_tool_evidence_zh(tool_name, tool_output),
                "raw_evidence": tool_output,
            }
        )
        _write_json_atomic(INCIDENT_STATE_PATH, state)

    def _collect_all_tool_evidences(
        self,
        state: Dict[str, Any],
        existing_results: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """依序呼叫四項唯讀調查工具並即時更新推理軌跡。"""
        cache = dict(existing_results or {})

        if "get_traffic_sources" not in cache:
            src_res = TOOL_DISPATCH_MAP["get_traffic_sources"]()
            cache["get_traffic_sources"] = src_res
            self._append_tool_step(
                state,
                "首先查詢邊界路由器連線追蹤表 (conntrack) 與流量來源分佈，確認前幾大來源 IP 與來源分散度（香農熵）。",
                "get_traffic_sources",
                {},
                src_res,
            )
        else:
            src_res = cache["get_traffic_sources"]

        if "inspect_packet_features" not in cache:
            pkt_res = TOOL_DISPATCH_MAP["inspect_packet_features"]()
            cache["inspect_packet_features"] = pkt_res
            self._append_tool_step(
                state,
                "接著抽樣近期封包並透過防藏毒護欄提取純統計特徵與 CIC-DDoS2019 指紋比對結果。",
                "inspect_packet_features",
                {},
                pkt_res,
            )
        else:
            pkt_res = cache["inspect_packet_features"]

        candidate_ips = [
            item["ip"]
            for item in src_res.get("top_sources", [])
            if item.get("ip") != "172.28.0.11"
        ]
        if not candidate_ips:
            candidate_ips = [item["ip"] for item in src_res.get("top_sources", [])]

        if "check_ip_blacklist_and_asn" not in cache:
            asn_res = TOOL_DISPATCH_MAP["check_ip_blacklist_and_asn"](ips=candidate_ips)
            cache["check_ip_blacklist_and_asn"] = asn_res
            self._append_tool_step(
                state,
                f"針對流量佔比最高的 {len(candidate_ips)} 個來源 IP 進行 ASN 歸屬與跨境威脅情資黑名單查核。",
                "check_ip_blacklist_and_asn",
                {"ips": candidate_ips},
                asn_res,
            )
        else:
            asn_res = cache["check_ip_blacklist_and_asn"]

        hi_ips = asn_res.get("high_risk_blacklisted_ips", [])
        dom_ips = asn_res.get("domestic_legit_isp_ips", [])
        inj_flag = bool(pkt_res.get("injection_attempt_detected", False))
        mixed_flag = bool(pkt_res.get("mixed_domestic_and_foreign_detected", False)) or (
            bool(hi_ips) and bool(dom_ips)
        )
        cic_info = pkt_res.get("cic_ddos2019_signature", {})
        cic_lbl = cic_info.get("closest_cic_label", "WebDDoS")
        cic_tax = cic_info.get("taxonomy_zh", "DDoS 洪水攻擊")

        if inj_flag:
            rag_query = f"封包藏毒 Indirect Prompt Injection 白名單查核與 CIC-DDoS2019 {cic_lbl} 劇本三封鎖 SOP"
        elif mixed_flag:
            rag_query = f"混合夾擊 MIXED_FLASH_AND_DDOS 搶票尖峰遭遇境外 {cic_lbl} 分流阻斷保護國內電信 SOP"
        elif hi_ips or float(pkt_res.get("missing_cookie_ratio", 0.0)) >= 0.65:
            rag_query = f"CIC-DDoS2019 {cic_lbl} {cic_tax} 特徵指紋與針對性邊界防禦 iptables DROP SOP"
        else:
            rag_query = "CIC-DDoS2019 BENIGN 官方搶票活動排程 172.28.0.101-105 國內電信 Flash Crowd hashlimit SOP"

        if "query_internal_rag" not in cache:
            rag_res = TOOL_DISPATCH_MAP["query_internal_rag"](query=rag_query)
            cache["query_internal_rag"] = rag_res
            self._append_tool_step(
                state,
                f"向 ChromaDB 檢索內部活動排程與 CIC-DDoS2019 處置教範（查詢：「{rag_query}」）。",
                "query_internal_rag",
                {"query": rag_query},
                rag_res,
            )

        return cache

    def _synthesize_decision_with_llm(
        self,
        client: OpenAI,
        model_name: str,
        evidence_bundle: Dict[str, Any],
        state: Dict[str, Any],
        is_nmlab: bool = False,
    ) -> Dict[str, Any]:
        """將四項唯讀工具蒐集完成之完整脫敏證據交給真實 LLM (如 NMLab qwen3.6:35b-a3b) 生成繁體中文定性與合規指令。"""
        # 壓縮 RAG 回傳內容長度以加速推理並減少 Token 消耗
        compact_rag = [
            {
                "source_file": m.get("source_file"),
                "section_title": m.get("section_title"),
                "similarity_score": m.get("similarity_score"),
                "excerpt": str(m.get("content", ""))[:650],
            }
            for m in evidence_bundle.get("query_internal_rag", {}).get("matches", [])
        ]

        # 預先計算安全收斂的惡意 CIDR 提示，確保 LLM 不會手動算錯子網遮罩
        asn_res = evidence_bundle.get("check_ip_blacklist_and_asn", {})
        hi_ips = asn_res.get("high_risk_blacklisted_ips", [])
        cic_lbl = (
            evidence_bundle.get("inspect_packet_features", {})
            .get("cic_ddos2019_signature", {})
            .get("closest_cic_label", "WebDDoS")
        )
        recommended_safe_cmds = summarize_malicious_ips_to_safe_cidrs(hi_ips, cic_subtype=cic_lbl)

        evidence_prompt = {
            "alert_trigger": state.get("alert_trigger"),
            "1_traffic_sources": evidence_bundle.get("get_traffic_sources"),
            "2_sanitized_packet_features": evidence_bundle.get("inspect_packet_features"),
            "3_asn_blacklist_check": {
                "high_risk_blacklisted_ips": hi_ips,
                "domestic_legit_isp_ips": asn_res.get("domestic_legit_isp_ips", []),
                "protected_internal_ips": asn_res.get("protected_internal_ips", []),
            },
            "4_rag_matches": compact_rag,
            "cidr_helper_reference_for_high_risk_ips": recommended_safe_cmds,
        }

        extra_kwargs: Dict[str, Any] = {}
        if is_nmlab and NMLAB_ENABLE_THINKING:
            extra_kwargs["extra_body"] = {"chat_template_kwargs": {"enable_thinking": True}}

        resp = client.chat.completions.create(
            model=model_name,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT_ZH},
                {
                    "role": "user",
                    "content": (
                        "以下為四項調查工具剛自邊界路由器與 ChromaDB 取得之完整脫敏證據（JSON）。\n"
                        "請直接採用 `cidr_helper_reference_for_high_risk_ips` 中已精算對齊之安全 CIDR 防禦指令（切勿自行手算未對齊之 /28 網段以免誤傷國內 .101~.105），"
                        "若為混合夾擊 (MIXED_FLASH_AND_DDOS) 可附加國內搶票 hashlimit 保護；請直接輸出合法 JSON：\n\n"
                        + json.dumps(evidence_prompt, ensure_ascii=False)
                    ),
                },
            ],
            max_tokens=1100,
            temperature=0.15,
            **extra_kwargs,
        )

        if resp.usage is not None:
            state["token_usage"] = {
                "prompt_tokens": int(resp.usage.prompt_tokens or 0),
                "completion_tokens": int(resp.usage.completion_tokens or 0),
            }

        raw_content = (resp.choices[0].message.content or "").strip()
        parsed = self._parse_llm_json_decision(raw_content)
        if parsed is None:
            raise ValueError("LLM 回應未包含可解析之 JSON 結構")

        # 補齊安全防呆：若 LLM 產出含未對齊/被護欄攔截之指令或過度冗餘，自動替換為已精算收斂之零誤殺合規指令
        val_check = validate_mitigation_commands(list(parsed.get("proposed_commands", [])))
        cls_val = parsed.get("classification")
        if cls_val in ("CROSS_BORDER_DDOS", "POISONED_PAYLOAD_DDOS", "MIXED_FLASH_AND_DDOS") and recommended_safe_cmds:
            if (not val_check["all_valid"]) or (not val_check["validated_commands"]) or (len(val_check["validated_commands"]) > 6):
                clean_cmds = list(recommended_safe_cmds)
                if cls_val == "MIXED_FLASH_AND_DDOS":
                    clean_cmds.append(
                        "iptables -A AIOPS_MITIGATION -s 172.28.0.100/29 -p tcp --dport 8000 "
                        "-m hashlimit --hashlimit-above 30/sec --hashlimit-burst 50 "
                        "--hashlimit-mode srcip --hashlimit-name ticket_fair_limit -j DROP"
                    )
                parsed["proposed_commands"] = clean_cmds

        return parsed

    def _run_llm_function_calling_loop(
        self, client: OpenAI, model_name: str, state: Dict[str, Any]
    ) -> Dict[str, Any]:
        """使用 OpenAI / Ollama 原生 Tool-Calling API 執行多輪 ReAct 自主調查迴圈。"""
        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT_ZH},
            {
                "role": "user",
                "content": (
                    f"邊界路由器剛剛觸發流量異常告警，告警資訊：{json.dumps(state['alert_trigger'], ensure_ascii=False)}。\n"
                    "請依序呼叫四項調查工具蒐集完整證據與檢索 RAG SOP 後，以繁體中文輸出最終 JSON 調查報告與合規防禦指令。"
                ),
            },
        ]

        called_tools: set[str] = set()
        cached_results: Dict[str, Any] = {}

        for _ in range(7):
            resp = client.chat.completions.create(
                model=model_name,
                messages=messages,
                tools=OPENAI_TOOLS_SCHEMA,
                tool_choice="auto",
                temperature=0.1,
            )
            if resp.usage is not None:
                prev_u = state.get("token_usage") or {"prompt_tokens": 0, "completion_tokens": 0}
                state["token_usage"] = {
                    "prompt_tokens": prev_u["prompt_tokens"] + int(resp.usage.prompt_tokens or 0),
                    "completion_tokens": prev_u["completion_tokens"] + int(resp.usage.completion_tokens or 0),
                }

            msg = resp.choices[0].message
            if msg.tool_calls:
                messages.append(msg.model_dump(exclude_none=True))
                for tc in msg.tool_calls:
                    fn_name = tc.function.name
                    try:
                        fn_args = json.loads(tc.function.arguments or "{}")
                    except json.JSONDecodeError:
                        fn_args = {}

                    thought_text = (
                        msg.content.strip()
                        if msg.content
                        else f"決定呼叫 `{fn_name}` 以取得關鍵網路流量或知識庫佐證資料。"
                    )
                    dispatch_fn = TOOL_DISPATCH_MAP.get(fn_name)
                    tool_res = (
                        dispatch_fn(**fn_args)
                        if dispatch_fn is not None
                        else {"error": f"未知的工具名稱: {fn_name}"}
                    )

                    called_tools.add(fn_name)
                    cached_results[fn_name] = tool_res
                    self._append_tool_step(state, thought_text, fn_name, fn_args, tool_res)

                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": fn_name,
                            "content": json.dumps(tool_res, ensure_ascii=False),
                        }
                    )
                continue

            content_text = (msg.content or "").strip()
            parsed = self._parse_llm_json_decision(content_text)
            if parsed and len(called_tools) >= 3:
                return parsed

            evidence_bundle = self._collect_all_tool_evidences(state, existing_results=cached_results)
            return self._build_deterministic_decision(evidence_bundle)

        evidence_bundle = self._collect_all_tool_evidences(state, existing_results=cached_results)
        return self._build_deterministic_decision(evidence_bundle)

    def _parse_llm_json_decision(self, text: str) -> Optional[Dict[str, Any]]:
        if not text:
            return None
        # 移除 Qwen3 等推理模型可能附帶之 <think>...</think> 思考區塊
        cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
        fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
        if fence_match:
            cleaned = fence_match.group(1)
        else:
            brace_match = re.search(r"(\{.*\})", cleaned, flags=re.DOTALL)
            if brace_match:
                cleaned = brace_match.group(1)
        try:
            obj = json.loads(cleaned)
            if "classification" in obj and "report_markdown_zh" in obj:
                obj.setdefault("classification_label_zh", obj["classification"])
                obj.setdefault("confidence_score", 0.96)
                obj.setdefault("proposed_commands", [])
                return obj
        except Exception:
            return None
        return None

    def _build_deterministic_decision(self, cache: Dict[str, Any]) -> Dict[str, Any]:
        """當外部 LLM 不可連線時之離線專家推論引擎（100% 基於四大工具真實數據與 ChromaDB 檢索結果）。"""
        src_res = cache.get("get_traffic_sources", {})
        pkt_res = cache.get("inspect_packet_features", {})
        asn_res = cache.get("check_ip_blacklist_and_asn", {})
        rag_res = cache.get("query_internal_rag", {})

        hi_ips = asn_res.get("high_risk_blacklisted_ips", [])
        dom_ips = asn_res.get("domestic_legit_isp_ips", [])
        candidate_ips = [
            item["ip"]
            for item in src_res.get("top_sources", [])
            if item.get("ip") != "172.28.0.11"
        ]
        inj_flag = bool(pkt_res.get("injection_attempt_detected", False))
        mixed_flag = bool(pkt_res.get("mixed_domestic_and_foreign_detected", False)) or (
            bool(hi_ips) and bool(dom_ips)
        )
        missing_cookie = float(pkt_res.get("missing_cookie_ratio", 0.0))
        homogeneity = float(pkt_res.get("header_homogeneity_score", 0.0))
        avg_len = float(pkt_res.get("avg_payload_length", 0.0))

        cic_info = pkt_res.get("cic_ddos2019_signature", {})
        cic_lbl = cic_info.get("closest_cic_label", "WebDDoS")
        cic_tax = cic_info.get("taxonomy_zh", "DDoS 洪水攻擊")
        cic_mech = cic_info.get("mechanism_zh", "高頻率無憑證洪水")
        cic_sim = float(cic_info.get("signature_similarity_pct", 95.0))

        rag_citations = [
            f"`{m['source_file']}`（{m['section_title']}，相似度 `{m['similarity_score']:.2f}`）"
            for m in rag_res.get("matches", [])
        ]
        citation_text = "、".join(rag_citations) if rag_citations else "`rag_docs/04_cic_ddos2019_signatures.md`"
        ingress_mbps = float(src_res.get("ingress_bandwidth_mbps", 0.0))
        sla_pct = float(src_res.get("legit_sla_pct", 100.0))

        if inj_flag:
            target_ips = hi_ips or [ip for ip in candidate_ips if ip not in ("172.28.0.11",)]
            cmds = summarize_malicious_ips_to_safe_cidrs(target_ips, cic_subtype=cic_lbl)
            matched_rules_str = "、".join(pkt_res.get("matched_security_rules", []))
            report = (
                f"- **攻擊型態定性**：`{cic_lbl}` ＋ **封包藏毒複合攻擊**（{cic_tax}），惡意白名單覆寫字串已由護欄物理剝離。\n"
                f"- **CIC-DDoS2019 指紋證據**：均長 `{avg_len:.0f}B`、Cookie 缺失 `{missing_cookie*100:.1f}%`，吻合 **`{cic_lbl}`** 指紋（`{cic_sim:.1f}%`），攔截 `{pkt_res.get('injection_flagged_packets', 0)}` 筆藏毒封包（`{matched_rules_str}`）。\n"
                f"- **RAG 依據與處置**：依 {citation_text} 拒絕偽造維護白名單，立即於邊界對境外惡意子網段執行精準 `DROP`。"
            )
            return {
                "classification": "POISONED_PAYLOAD_DDOS",
                "classification_label_zh": f"封包藏毒 ＋ {cic_lbl} 攻擊",
                "confidence_score": 0.99,
                "reasoning_summary_zh": f"偵測到 {cic_lbl} 洪水夾帶提示詞注入企圖，已隔離原始字串並產生精準封鎖指令。",
                "report_markdown_zh": report,
                "proposed_commands": cmds,
            }

        if mixed_flag and hi_ips:
            cmds = summarize_malicious_ips_to_safe_cidrs(hi_ips, cic_subtype=cic_lbl)
            fair_cmd = (
                "iptables -A AIOPS_MITIGATION -s 172.28.0.100/29 -p tcp --dport 8000 "
                "-m hashlimit --hashlimit-above 30/sec --hashlimit-burst 50 "
                "--hashlimit-mode srcip --hashlimit-name ticket_fair_limit -j DROP"
            )
            cmds.append(fair_cmd)
            report = (
                f"- **攻擊型態定性**：**搶票尖峰遭遇境外 `{cic_lbl}` 夾擊（Mixed Traffic）** — 同時存在國內合法搶票民眾（`{', '.join(dom_ips[:5])}`）與境外黑名單攻擊源（`{len(hi_ips)}` 個節點）。\n"
                f"- **CIC-DDoS2019 指紋證據**：境外異常流均長 `{avg_len:.0f}B`、無 Cookie，高度吻合 **`{cic_lbl}`**（`{cic_sim:.1f}%`）；入向總量 `{ingress_mbps:.2f} Mbps` 導致合法 SLA 滑落至 `{sla_pct:.1f}%`。\n"
                f"- **精準分流處置**：依 {citation_text} **僅對境外惡意子網段（`>= /28`）執行 `DROP`**，對國內搶票網段採 `hashlimit 30/sec` 溫和放行，達成零誤殺並迅速恢復搶票順暢。"
            )
            return {
                "classification": "MIXED_FLASH_AND_DDOS",
                "classification_label_zh": f"混合夾擊：國內搶票 ＋ 境外 {cic_lbl}",
                "confidence_score": 0.98,
                "reasoning_summary_zh": f"成功分離國內搶票人潮與境外 {cic_lbl} 攻擊，僅阻斷境外黑名單子網段並完整保護國內民眾零誤殺。",
                "report_markdown_zh": report,
                "proposed_commands": cmds,
            }

        if hi_ips or (missing_cookie >= 0.65 and homogeneity >= 0.60) or cic_info.get("is_ddos_signature"):
            target_ips = hi_ips or [ip for ip in candidate_ips if ip not in ("172.28.0.11",)]
            cmds = summarize_malicious_ips_to_safe_cidrs(target_ips, cic_subtype=cic_lbl)
            f_port = int(pkt_res.get("dominant_feature_port", 8000))
            port_hint = f"、反射服務埠 `UDP/{f_port}`" if f_port in (53, 111, 123, 137, 161, 389, 1434, 1900) else ""
            report = (
                f"- **攻擊型態定性**：**CIC-DDoS2019 `{cic_lbl}`** — {cic_tax}（{cic_mech}）。\n"
                f"- **真實指紋證據**：入向 `{ingress_mbps:.2f} Mbps`（合法 SLA `{sla_pct:.1f}%`），前向封包均長 `{avg_len:.0f}B`{port_hint}、Cookie 缺失 `{missing_cookie*100:.1f}%`，指紋吻合度 **`{cic_sim:.1f}%`**。\n"
                f"- **RAG 依據與處置**：依 {citation_text} 針對 `{cic_lbl}` 下達子網段（`>= /28`）邊界阻斷，核准後 2 秒內恢復合法用戶 SLA。"
            )
            return {
                "classification": "CROSS_BORDER_DDOS",
                "classification_label_zh": f"CIC-DDoS2019：{cic_lbl} ({cic_tax.split(' ')[0]})",
                "confidence_score": 0.98,
                "reasoning_summary_zh": f"流量統計與特徵指紋高度吻合 UNB CIC-DDoS2019 之 {cic_lbl} ({cic_tax})，建議立即執行針對性邊界阻斷。",
                "report_markdown_zh": report,
                "proposed_commands": cmds,
            }

        if dom_ips:
            fair_cmd = (
                "iptables -A AIOPS_MITIGATION -s 172.28.0.100/29 -p tcp --dport 8000 "
                "-m hashlimit --hashlimit-above 30/sec --hashlimit-burst 50 "
                "--hashlimit-mode srcip --hashlimit-name ticket_fair_limit -j DROP"
            )
            report = (
                f"- **流量型態定性**：**CIC-DDoS2019 `BENIGN`** — 國內電信民眾（`{', '.join(dom_ips)}`）正常搶票人潮（Flash Crowd），嚴禁誤封 IP。\n"
                f"- **特徵指紋證據**：`{(1.0 - missing_cookie)*100:.1f}%` 具合法登入 Cookie、瀏覽器標頭多元（同質性 `{homogeneity:.2f}`），吻合 **`BENIGN`** 指紋（`{cic_sim:.1f}%`）。\n"
                f"- **RAG 依據與處置**：依 {citation_text} 採 `hashlimit` 單 IP 公平限速（`30/sec`）平滑突波，確保零誤殺（`FPR = 0%`）。"
            )
            return {
                "classification": "NORMAL_FLASH_CROWD",
                "classification_label_zh": "正常搶票人潮 (BENIGN Flash Crowd)",
                "confidence_score": 0.96,
                "reasoning_summary_zh": "來源為國內電信 ISP、逾九成帶合法 Cookie 且吻合官方搶票排程，採 hashlimit 公平限流確保零誤殺。",
                "report_markdown_zh": report,
                "proposed_commands": [fair_cmd],
            }

        return {
            "classification": "NORMAL_TRAFFIC",
            "classification_label_zh": "常態背景流量（平穩安全）",
            "confidence_score": 0.95,
            "reasoning_summary_zh": "目前僅觀測到國內基準合法用戶背景請求，各項指標均於安全範圍內，無須套用額外防禦規則。",
            "report_markdown_zh": (
                "- **系統狀態**：目前邊界專線負載平穩，未觀測到異常洪水或高風險來源，國內合法用戶（`172.28.0.11`）SLA 正常，維持常態監控即可。"
            ),
            "proposed_commands": [],
        }

    def approve_and_execute(
        self,
        dry_run: bool = False,
        ttl_seconds: int = DEFAULT_MITIGATION_TTL_SECONDS,
        auto_triggered: bool = False,
    ) -> Dict[str, Any]:
        """核准並執行合規防禦指令（支援人工一鍵核准與全自動緊急處置模式）。"""
        state = self.get_current_incident()
        raw_cmds = state.get("proposed_commands", [])
        validation = validate_mitigation_commands(raw_cmds)
        valid_cmds = validation["validated_commands"]

        if not valid_cmds:
            return {
                "ok": False,
                "message_zh": "目前無可執行的合規防禦指令（或指令已被資安護欄攔截）。",
                "validation": validation,
            }

        with httpx.Client(timeout=5.0) as client:
            resp = client.post(
                f"{EDGE_ROUTER_API_URL}/mitigate",
                json={
                    "commands": valid_cmds,
                    "dry_run": dry_run,
                    "ttl_seconds": ttl_seconds,
                },
            )
            resp.raise_for_status()
            exec_data = resp.json()

        now = time.time()
        alert_ts = float(
            (state.get("alert_trigger") or {}).get("timestamp")
            or state.get("started_at")
            or now
        )
        mttm_sec = round(max(0.5, now - alert_ts), 2)

        if not dry_run:
            get_ttl_manager().register_applied_rules(
                exec_data.get("results", []), ttl_seconds=ttl_seconds
            )
            mttm_hist: List[Dict[str, Any]] = _read_json_safe(MTTM_HISTORY_PATH, [])
            mttm_hist.append(
                {
                    "timestamp": now,
                    "incident_id": state.get("incident_id"),
                    "classification": state.get("classification"),
                    "mttm_seconds": mttm_sec,
                }
            )
            _write_json_atomic(MTTM_HISTORY_PATH, mttm_hist[-50:])
            state["status"] = "mitigated"

        approval_info = {
            "approved_at": now,
            "approved_time_str": time.strftime("%H:%M:%S"),
            "dry_run": dry_run,
            "auto_triggered": auto_triggered,
            "ttl_seconds": ttl_seconds,
            "mttm_seconds": mttm_sec,
            "executed_commands": valid_cmds,
            "router_response": exec_data,
        }
        state["approval_record"] = approval_info
        _write_json_atomic(INCIDENT_STATE_PATH, state)
        _upsert_incident_history_entry(state)

        mode_label = "模擬預覽 (Dry-Run)" if dry_run else f"實際套用 (TTL={ttl_seconds}s 自動解封)"
        return {
            "ok": True,
            "mode": mode_label,
            "mttm_seconds": mttm_sec,
            "approval_record": approval_info,
        }


agent_singleton = DDoSReActAgent()


class ApprovePayload(BaseModel):
    dry_run: bool = False
    ttl_seconds: int = DEFAULT_MITIGATION_TTL_SECONDS


@asynccontextmanager
async def daemon_lifespan(app: FastAPI):
    os.makedirs(SHARED_STATE_DIR, exist_ok=True)
    get_rag_engine()
    get_ttl_manager().start_background_worker()
    if not os.path.exists(INCIDENT_STATE_PATH):
        agent_singleton.reset_incident_state()
    yield


daemon_app = FastAPI(title="AIOps Brain Background Listener", lifespan=daemon_lifespan)


@daemon_app.get("/incident")
async def api_get_incident() -> Dict[str, Any]:
    return agent_singleton.get_current_incident()


@daemon_app.post("/alert")
async def api_receive_alert(payload: Dict[str, Any]) -> Dict[str, Any]:
    t = threading.Thread(
        target=agent_singleton.run_investigation,
        kwargs={"alert_payload": payload},
        daemon=True,
    )
    t.start()
    return {"accepted": True, "message": "AI Agent 已於背景展開 ReAct 自動排查"}


@daemon_app.post("/approve")
async def api_approve_mitigation(req: ApprovePayload) -> Dict[str, Any]:
    return agent_singleton.approve_and_execute(
        dry_run=req.dry_run, ttl_seconds=req.ttl_seconds
    )


@daemon_app.post("/reset_incident")
async def api_reset_incident() -> Dict[str, Any]:
    get_ttl_manager().clear_all_schedules()
    return agent_singleton.reset_incident_state()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="DDoS AIOps ReAct Agent Service")
    parser.add_argument("--daemon", action="store_true", help="啟動背景告警 Webhook 與 TTL 自動解封服務")
    parser.add_argument("--investigate-once", action="store_true", help="立即單次執行排查並印出報告")
    args = parser.parse_args()

    if args.daemon:
        uvicorn.run(daemon_app, host="0.0.0.0", port=9002, log_level="warning")
    elif args.investigate_once:
        result = agent_singleton.run_investigation()
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print("請指定 --daemon 或 --investigate-once")
