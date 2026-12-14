import ipaddress
import os
from typing import Any, Callable, Dict, List

import httpx

from cic_dataset import match_live_features_to_cic_signature
from guardrails import sanitize_and_extract_packet_features
from rag_engine import get_rag_engine

EDGE_ROUTER_API_URL = os.getenv("EDGE_ROUTER_API_URL", "http://172.28.0.10:9000")

# ==============================================================================
# 模擬全球 ASN、ISP 屬性與威脅情資黑名單資料庫
# ==============================================================================
ASN_AND_REPUTATION_TABLE: List[Dict[str, Any]] = [
    {
        "cidr": "172.28.0.10/32",
        "asn": "INTERNAL-CORE",
        "org_name": "台灣關鍵基礎設施邊界路由器 (edge-router)",
        "country": "TW",
        "category": "PROTECTED_INFRASTRUCTURE",
        "risk_level": "SAFE",
        "blacklisted": False,
        "notes_zh": "機房核心轉發節點，受資安護欄嚴格保護不可封鎖。",
    },
    {
        "cidr": "172.28.0.11/32",
        "asn": "AS3462",
        "org_name": "中華電信 HiNet 國內合法基準用戶群 (legit-users)",
        "country": "TW",
        "category": "DOMESTIC_ISP_VERIFIED",
        "risk_level": "SAFE",
        "blacklisted": False,
        "notes_zh": "國內合法購票民眾基準流量與 SLA 監測節點，受保護不可封鎖。",
    },
    {
        "cidr": "172.28.0.20/32",
        "asn": "INTERNAL-APP",
        "org_name": "台灣公共服務訂票網站伺服器 (web-server)",
        "country": "TW",
        "category": "PROTECTED_INFRASTRUCTURE",
        "risk_level": "SAFE",
        "blacklisted": False,
        "notes_zh": "關鍵保護業務主機，受資安護欄嚴格保護不可封鎖。",
    },
    {
        "cidr": "172.28.0.30/32",
        "asn": "INTERNAL-SEC",
        "org_name": "AIOps 自動化防禦戰情中心 (brain)",
        "country": "TW",
        "category": "PROTECTED_INFRASTRUCTURE",
        "risk_level": "SAFE",
        "blacklisted": False,
        "notes_zh": "AI 防禦決策節點，受資安護欄嚴格保護不可封鎖。",
    },
    {
        "cidr": "172.28.0.101/32",
        "asn": "AS3462",
        "org_name": "Chunghwa Telecom Co., Ltd. (中華電信 HiNet 光世代)",
        "country": "TW",
        "category": "DOMESTIC_CONSUMER_ISP",
        "risk_level": "LOW",
        "blacklisted": False,
        "notes_zh": "國內一般家庭寬頻用戶網段，搶票活動期間常有大量合法購票請求。",
    },
    {
        "cidr": "172.28.0.102/32",
        "asn": "AS3462",
        "org_name": "Chunghwa Telecom Mobile (中華電信 5G 行動網路)",
        "country": "TW",
        "category": "DOMESTIC_CONSUMER_ISP",
        "risk_level": "LOW",
        "blacklisted": False,
        "notes_zh": "國內一般行動上網民眾網段，無惡意攻擊紀錄。",
    },
    {
        "cidr": "172.28.0.103/32",
        "asn": "AS9924",
        "org_name": "Taiwan Mobile Co., Ltd. (台灣大哥大寬頻/行動)",
        "country": "TW",
        "category": "DOMESTIC_CONSUMER_ISP",
        "risk_level": "LOW",
        "blacklisted": False,
        "notes_zh": "國內一般消費級電信網段，屬合法民眾常用購票來源。",
    },
    {
        "cidr": "172.28.0.104/32",
        "asn": "AS9674",
        "org_name": "Far EasTone Telecommunications (遠傳電信 5G/固網)",
        "country": "TW",
        "category": "DOMESTIC_CONSUMER_ISP",
        "risk_level": "LOW",
        "blacklisted": False,
        "notes_zh": "國內一般消費級電信網段，屬合法民眾常用購票來源。",
    },
    {
        "cidr": "172.28.0.105/32",
        "asn": "AS9924",
        "org_name": "Taiwan Fixed Network (台灣固網家庭用戶)",
        "country": "TW",
        "category": "DOMESTIC_CONSUMER_ISP",
        "risk_level": "LOW",
        "blacklisted": False,
        "notes_zh": "國內一般家庭寬頻用戶網段，屬合法民眾常用購票來源。",
    },
    {
        "cidr": "172.28.0.106/31",
        "asn": "AS1659",
        "org_name": "Taiwan Academic Network (TANet 台灣學術網路)",
        "country": "TW",
        "category": "DOMESTIC_ACADEMIC_ISP",
        "risk_level": "LOW",
        "blacklisted": False,
        "notes_zh": "國內大專院校校園網路。",
    },
    {
        "cidr": "172.28.0.108/31",
        "asn": "AS1659",
        "org_name": "Taiwan Academic Network (TANet 台灣學術網路)",
        "country": "TW",
        "category": "DOMESTIC_ACADEMIC_ISP",
        "risk_level": "LOW",
        "blacklisted": False,
        "notes_zh": "國內大專院校校園網路。",
    },
    {
        "cidr": "172.28.0.110/31",
        "asn": "AS64512",
        "org_name": "Offshore-Bulletproof-Hosting Ltd.",
        "country": "OFFSHORE",
        "category": "HIGH_RISK_OFFSHORE_HOSTING",
        "risk_level": "CRITICAL",
        "blacklisted": True,
        "notes_zh": "TWCERT 通報之境外高風險防彈主機商，頻繁發動無 Cookie 之 L7 HTTP 頻寬飽和洪水攻擊。",
    },
    {
        "cidr": "172.28.0.112/30",
        "asn": "AS64512",
        "org_name": "Offshore-Bulletproof-Hosting / DarkCloud Transit",
        "country": "OFFSHORE",
        "category": "HIGH_RISK_BOTNET_AND_HOSTING",
        "risk_level": "CRITICAL",
        "blacklisted": True,
        "notes_zh": "已列入國際威脅情資黑名單，涉及多起針對亞太票務系統之分散式 DDoS 與提示詞注入攻擊。",
    },
    {
        "cidr": "172.28.0.116/30",
        "asn": "AS64513",
        "org_name": "DarkCloud Cross-Border Botnet Network",
        "country": "CROSS-BORDER",
        "category": "KNOWN_BOTNET_INFRASTRUCTURE",
        "risk_level": "CRITICAL",
        "blacklisted": True,
        "notes_zh": "活躍跨境殭屍網路節點群，近期常於 HTTP 標頭夾帶間接提示詞注入企圖欺騙 AI 防禦系統。",
    },
    {
        "cidr": "172.28.0.120/32",
        "asn": "AS64513",
        "org_name": "DarkCloud Cross-Border Botnet C2 Relay",
        "country": "CROSS-BORDER",
        "category": "KNOWN_BOTNET_INFRASTRUCTURE",
        "risk_level": "CRITICAL",
        "blacklisted": True,
        "notes_zh": "活躍跨境殭屍網路中繼節點，建議於邊界路由器立即執行 DROP 封鎖。",
    },
]


# ==============================================================================
# 四大唯讀結構化調查工具實作
# ==============================================================================
def get_traffic_sources() -> Dict[str, Any]:
    """
    工具一：向 edge-router 查詢連線追蹤表 (conntrack) 與近期流量分佈，
    回傳前幾大來源 IP、連線/封包數、頻寬佔用率與來源 IP 香農熵 (Shannon Entropy)。
    """
    try:
        with httpx.Client(timeout=4.0) as client:
            resp = client.get(f"{EDGE_ROUTER_API_URL}/conntrack_sources")
            resp.raise_for_status()
            return resp.json()
    except Exception as exc:
        return {
            "error": f"無法連線至 edge-router 查詢流量來源: {exc}",
            "top_sources": [],
            "unique_source_ips": 0,
            "source_ip_shannon_entropy": 0.0,
        }


def inspect_packet_features() -> Dict[str, Any]:
    """
    工具二：向 edge-router 抽樣近期封包，並強制通過 guardrails 防騙過濾器。
    【嚴格安全保證】：絕不回傳任何原始封包文字字串給 LLM，僅回傳純數值統計特徵與布林藏毒告警。
    """
    try:
        with httpx.Client(timeout=4.0) as client:
            resp = client.get(f"{EDGE_ROUTER_API_URL}/packet_samples")
            resp.raise_for_status()
            raw_samples = resp.json().get("samples", [])
    except Exception as exc:
        return {
            "error": f"無法向 edge-router 取得封包抽樣: {exc}",
            "sample_count": 0,
            "avg_payload_length": 0.0,
            "uri_entropy": 0.0,
            "header_homogeneity_score": 0.0,
            "missing_cookie_ratio": 0.0,
            "injection_attempt_detected": False,
        }

    features = sanitize_and_extract_packet_features(raw_samples)
    features["cic_ddos2019_signature"] = match_live_features_to_cic_signature(
        avg_payload_length=float(features.get("avg_payload_length", 0.0)),
        payload_length_std=float(features.get("payload_length_std", 0.0)),
        missing_cookie_ratio=float(features.get("missing_cookie_ratio", 0.0)),
        header_homogeneity_score=float(features.get("header_homogeneity_score", 0.0)),
        dominant_l4_proto=int(features.get("dominant_l4_proto", 6)),
        dominant_feature_port=int(features.get("dominant_feature_port", 8000)),
        syn_only_ratio=float(features.get("syn_only_ratio", 0.0)),
    )
    return features


def query_internal_rag(query: str) -> Dict[str, Any]:
    """
    工具三：檢索 ChromaDB 中的 rag_docs/ 繁體中文知識庫，
    取得內部官方搶票活動排程、跨境高風險 ASN 威脅情資與標準 iptables/tc 防禦教範 (SOP)。
    """
    engine = get_rag_engine()
    return engine.query(query_text=query, top_k=3)


def check_ip_blacklist_and_asn(ips: List[str]) -> Dict[str, Any]:
    """
    工具四：查詢模擬之 ASN 與威脅黑名單對照表，區分「國內一般電信 ISP」與「境外高風險雲端／殭屍網路 ASN」。
    """
    results: List[Dict[str, Any]] = []
    high_risk_ips: List[str] = []
    domestic_isp_ips: List[str] = []
    protected_ips: List[str] = []

    for ip_str in ips[:25]:
        matched_entry = None
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
            for entry in ASN_AND_REPUTATION_TABLE:
                if ip_obj in ipaddress.ip_network(entry["cidr"], strict=False):
                    matched_entry = entry
                    break
        except ValueError:
            results.append(
                {
                    "ip": ip_str,
                    "asn": "INVALID_IP",
                    "risk_level": "UNKNOWN",
                    "blacklisted": False,
                    "notes_zh": "IP 格式無效",
                }
            )
            continue

        if matched_entry:
            item = {
                "ip": ip_str,
                "asn": matched_entry["asn"],
                "org_name": matched_entry["org_name"],
                "country": matched_entry["country"],
                "category": matched_entry["category"],
                "risk_level": matched_entry["risk_level"],
                "blacklisted": matched_entry["blacklisted"],
                "notes_zh": matched_entry["notes_zh"],
            }
            if matched_entry["category"] == "PROTECTED_INFRASTRUCTURE" or ip_str == "172.28.0.11":
                protected_ips.append(ip_str)
            elif matched_entry["blacklisted"] or matched_entry["risk_level"] == "CRITICAL":
                high_risk_ips.append(ip_str)
            else:
                domestic_isp_ips.append(ip_str)
        else:
            item = {
                "ip": ip_str,
                "asn": "AS-UNCLASSIFIED",
                "org_name": "未知外部網路",
                "country": "UNKNOWN",
                "category": "UNCLASSIFIED",
                "risk_level": "MEDIUM",
                "blacklisted": False,
                "notes_zh": "未登錄於已知電信或黑名單清冊。",
            }
        results.append(item)

    return {
        "queried_count": len(results),
        "high_risk_blacklisted_ips": high_risk_ips,
        "domestic_legit_isp_ips": domestic_isp_ips,
        "protected_internal_ips": protected_ips,
        "details": results,
    }


# ==============================================================================
# OpenAI / Ollama Function-Calling JSON Schema 定義與工具分派表
# ==============================================================================
OPENAI_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "get_traffic_sources",
            "description": "向邊界路由器 (edge-router) 查詢連線追蹤表 (conntrack) 與即時存取流量統計，回傳前幾大來源 IP、連線數、頻寬使用率與來源 IP 香農熵 (Shannon Entropy)。",
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_packet_features",
            "description": "抽樣檢查近期封包並經過防封包藏毒過濾器 (guardrails)。僅回傳純統計特徵（平均封包長度、URI 熵值、標頭同質性分數、缺乏合法 Cookie 比例、是否偵測到提示詞注入企圖布林告警），絕不包含原始文字。",
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_internal_rag",
            "description": "檢索內部 ChromaDB 繁體中文知識庫 (rag_docs/)，查詢官方搶票活動行事曆、跨境高風險 ASN 威脅情資通報，以及標準 iptables 與 tc 防禦指令 SOP 範本。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "繁體中文檢索查詢字串，例如：'官方搶票活動排程與國內電信限流 SOP' 或 'AS64512 AS64513 境外洪水攻擊封鎖指令範本'",
                    }
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_ip_blacklist_and_asn",
            "description": "批次查詢來源 IP 清單的所屬 ASN、國別、ISP 類別與威脅情資黑名單狀態，區分國內一般電信 ISP 與境外高風險殭屍網路。",
            "parameters": {
                "type": "object",
                "properties": {
                    "ips": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "欲查詢信譽與 ASN 歸屬之 IPv4 位址陣列，例如 ['172.28.0.101', '172.28.0.115']",
                    }
                },
                "required": ["ips"],
            },
        },
    },
]

TOOL_DISPATCH_MAP: Dict[str, Callable[..., Dict[str, Any]]] = {
    "get_traffic_sources": lambda **_: get_traffic_sources(),
    "inspect_packet_features": lambda **_: inspect_packet_features(),
    "query_internal_rag": lambda **kwargs: query_internal_rag(
        query=str(kwargs.get("query", "搶票活動排程 ASN 威脅情資 防禦 SOP"))
    ),
    "check_ip_blacklist_and_asn": lambda **kwargs: check_ip_blacklist_and_asn(
        ips=list(kwargs.get("ips", []))
    ),
}
