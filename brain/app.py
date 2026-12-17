import html
import json
import os
import threading
import time
from typing import Any, Dict, List, Tuple

import httpx
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components
from plotly.subplots import make_subplots

from agent import (
    MTTM_HISTORY_PATH,
    agent_singleton,
    build_incident_markdown_export,
    clear_timeline_events,
    get_incident_history,
    get_runtime_config,
    get_timeline_events,
    record_timeline_event,
    save_runtime_config,
)
from benchmark import (
    BENCHMARK_OUTPUT_PATH,
    build_benchmark_csv_report,
    build_benchmark_markdown_report,
    run_benchmark,
)
from cic_dataset import (
    ACTIVE_REPLAY_CSV,
    evaluate_cic_dataset,
    inspect_real_cic_directory,
    resample_from_real_cic_directory,
    save_uploaded_cic_dataset,
)
from guardrails import DEFAULT_MITIGATION_TTL_SECONDS, get_ttl_manager
from topology_viz import build_live_topology_html

SHARED_STATE_DIR = os.getenv("SHARED_STATE_DIR", "/shared_state")
EDGE_ROUTER_API_URL = os.getenv("EDGE_ROUTER_API_URL", "http://172.28.0.10:9000")
TRAFFIC_SIM_API_URL = os.getenv("TRAFFIC_SIM_API_URL", "http://172.28.0.12:9001")
BRAIN_DAEMON_LOCAL_URL = "http://127.0.0.1:9002"

st.set_page_config(
    page_title="CIC-DDoS2019 AIOps 自動化防禦戰情室",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ==============================================================================
# 精品企業級亮色戰情室設計系統 (Boutique Light SecOps UI — Cloudflare / Linear Style)
# ==============================================================================
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;600;700;800&family=Noto+Sans+TC:wght@400;500;700;800&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', 'Noto Sans TC', -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Microsoft JhengHei', sans-serif !important;
    }
    .stApp {
        background-color: #F4F7FB;
        background-image: radial-gradient(at 80% 0%, rgba(219, 234, 254, 0.35) 0px, transparent 50%);
        color: #0F172A;
    }
    header[data-testid="stHeader"] {
        background-color: rgba(244, 247, 251, 0.85) !important;
        backdrop-filter: blur(10px);
        border-bottom: 1px solid rgba(226, 232, 240, 0.65);
    }
    /* 隱藏每秒 @st.fragment 自動刷新時右上角閃爍的 Running 與開發用 Deploy 按鈕 */
    div[data-testid="stStatusWidget"],
    .stAppDeployButton,
    div[data-testid="stToolbar"] button[kind="header"] {
        display: none !important;
    }
    .block-container {
        padding-top: 3.4rem !important;
        padding-bottom: 2.2rem !important;
        max-width: 1380px !important;
    }

    /* 左側精品控制台 */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #FFFFFF 0%, #F8FAFC 100%);
        border-right: 1px solid #E2E8F0;
    }
    section[data-testid="stSidebar"] .block-container {
        padding-top: 1.25rem !important;
        padding-bottom: 1.25rem !important;
    }
    section[data-testid="stSidebar"] div[data-testid="stExpander"] {
        background: #FFFFFF;
        border: 1px solid #E2E8F0 !important;
        border-radius: 11px !important;
        margin-top: 6px;
    }
    .sb-brand {
        display: flex;
        align-items: center;
        gap: 10px;
        padding-bottom: 11px;
        margin-bottom: 8px;
        border-bottom: 1px solid #EEF2F6;
    }
    .sb-logo {
        width: 32px;
        height: 32px;
        border-radius: 9px;
        background: linear-gradient(135deg, #2563EB 0%, #0EA5E9 100%);
        color: #FFFFFF;
        display: flex;
        align-items: center;
        justify-content: center;
        box-shadow: 0 3px 10px rgba(37, 99, 235, 0.24);
        flex-shrink: 0;
    }
    .sb-section-lbl {
        font-size: 0.72rem;
        font-weight: 800;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #64748B;
        margin: 10px 0 6px 0;
    }
    .guardrail-strip {
        display: flex;
        flex-wrap: wrap;
        gap: 5px;
        margin-top: 8px;
    }
    .g-tag {
        font-size: 0.69rem;
        font-weight: 600;
        padding: 3px 8px;
        border-radius: 6px;
        background: #F8FAFC;
        color: #475569;
        border: 1px solid #E2E8F0;
    }

    /* 圖表下方極簡單行攻防時間軸列 */
    .tl-ribbon {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 6px 10px;
        margin-top: 4px;
        padding: 8px 12px;
        background: #F8FAFC;
        border: 1px solid #EEF2F6;
        border-radius: 10px;
        font-size: 0.76rem;
        color: #334155;
        line-height: 1.4;
    }
    .tl-head {
        font-size: 0.70rem;
        font-weight: 800;
        letter-spacing: 0.04em;
        color: #64748B;
        padding-right: 4px;
        border-right: 1px solid #E2E8F0;
    }
    .tl-item {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        white-space: nowrap;
    }
    .tl-dot {
        width: 7px;
        height: 7px;
        border-radius: 999px;
        flex-shrink: 0;
    }
    .tl-time {
        font-family: 'JetBrains Mono', ui-monospace, monospace;
        font-size: 0.71rem;
        color: #64748B;
    }
    .tl-lbl {
        font-weight: 600;
        color: #1E293B;
    }
    .tl-sep {
        color: #CBD5E1;
        font-weight: 700;
        user-select: none;
    }

    /* 統一純白多層柔影卡片 */
    div[data-testid="stVerticalBlockBorderWrapper"] {
        background-color: #FFFFFF;
        border: 1px solid #E2E8F0 !important;
        border-radius: 16px !important;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04), 0 6px 20px rgba(15, 23, 42, 0.025);
        padding: 8px 12px;
    }

    /* 精品頂部標頭列 */
    .cmd-header {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        background: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-radius: 16px;
        padding: 13px 18px;
        margin-bottom: 12px;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04), 0 6px 18px rgba(15, 23, 42, 0.025);
    }
    .cmd-left {
        display: flex;
        align-items: center;
        gap: 12px;
    }
    .cmd-badge-icon {
        width: 38px;
        height: 38px;
        border-radius: 11px;
        background: linear-gradient(135deg, #1D4ED8 0%, #0284C7 100%);
        color: #FFFFFF;
        display: flex;
        align-items: center;
        justify-content: center;
        box-shadow: 0 4px 12px rgba(29, 78, 216, 0.26);
        flex-shrink: 0;
    }
    .cmd-title {
        font-size: 1.24rem;
        font-weight: 800;
        color: #0F172A;
        letter-spacing: -0.3px;
        line-height: 1.2;
    }
    .cmd-subtitle {
        font-size: 0.77rem;
        font-weight: 500;
        color: #64748B;
        margin-top: 2px;
    }
    .cmd-meta {
        display: flex;
        flex-wrap: wrap;
        gap: 7px;
        align-items: center;
    }

    /* 膠囊狀態標籤 */
    .pill {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        padding: 4px 11px;
        border-radius: 999px;
        font-size: 0.75rem;
        font-weight: 700;
        border: 1px solid #E2E8F0;
        background-color: #F8FAFC;
        color: #334155;
    }
    .pill-safe { background-color: #ECFDF5; color: #047857; border-color: #A7F3D0; }
    .pill-danger { background-color: #FEF2F2; color: #B91C1C; border-color: #FECACA; }
    .pill-info { background-color: #EFF6FF; color: #1D4ED8; border-color: #BFDBFE; }

    /* 現代膠囊分段分頁 (Segmented Pill Tabs) */
    .stTabs [data-baseweb="tab-list"] {
        gap: 6px;
        background-color: #E8EEF5;
        padding: 4px;
        border-radius: 12px;
        border: 1px solid #DDE5EF;
        width: fit-content;
        margin-bottom: 10px;
    }
    .stTabs [data-baseweb="tab"] {
        height: 36px;
        padding: 0 18px !important;
        border-radius: 9px !important;
        font-weight: 700 !important;
        font-size: 0.88rem !important;
        color: #475569 !important;
        background-color: transparent !important;
        border: none !important;
    }
    .stTabs [aria-selected="true"] {
        background-color: #FFFFFF !important;
        color: #0F172A !important;
        box-shadow: 0 1px 4px rgba(15, 23, 42, 0.10) !important;
    }
    .stTabs [data-baseweb="tab-highlight"],
    .stTabs [data-baseweb="tab-border"] {
        display: none !important;
    }

    /* 精品客製化 KPI 卡片 */
    .kpi-card {
        background: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-top: 3px solid #2563EB;
        border-radius: 14px;
        padding: 13px 16px 12px 16px;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04), 0 6px 16px rgba(15, 23, 42, 0.025);
        margin-bottom: 8px;
    }
    .kpi-top {
        display: flex;
        justify-content: space-between;
        align-items: center;
        font-size: 0.78rem;
        font-weight: 700;
        color: #64748B;
        margin-bottom: 6px;
    }
    .kpi-value {
        font-family: 'JetBrains Mono', ui-monospace, monospace;
        font-variant-numeric: tabular-nums;
        font-size: 1.55rem;
        font-weight: 800;
        color: #0F172A;
        letter-spacing: -0.5px;
        line-height: 1.15;
    }
    .kpi-delta {
        display: inline-flex;
        align-items: center;
        margin-top: 7px;
        padding: 2px 9px;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 700;
    }
    .kd-safe { background: #ECFDF5; color: #047857; }
    .kd-warn { background: #FFFBEB; color: #B45309; }
    .kd-crit { background: #FEF2F2; color: #B91C1C; }
    .kd-info { background: #EFF6FF; color: #1D4ED8; }
    .kd-muted { background: #F1F5F9; color: #475569; }

    /* 美化主按鈕與程式碼區塊 */
    button[kind="primary"] {
        background: linear-gradient(135deg, #2563EB 0%, #1D4ED8 100%) !important;
        border: none !important;
        border-radius: 10px !important;
        font-weight: 700 !important;
        box-shadow: 0 2px 8px rgba(37, 99, 235, 0.25) !important;
    }
    button[kind="secondary"] {
        border-radius: 10px !important;
        border-color: #CBD5E1 !important;
        font-weight: 600 !important;
    }
    .stCodeBlock pre {
        border-radius: 10px !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ==============================================================================
# 精簡演練選單：7 大核心情境（主下拉） ＋ 12 類進階 CIC-DDoS2019 型態（折疊區）
# ==============================================================================
CORE_DEMO_SCENARIOS: List[Tuple[str, str, str]] = [
    ("正常搶票人潮 (BENIGN)", "flash_crowd", "BENIGN"),
    ("境外灰區 UDP 反射 (DrDoS_DNS)", "cic_DrDoS_DNS", "DrDoS_DNS"),
    ("搶票 ＋ 境外灰區夾擊 (Mixed)", "mixed_attack", "DrDoS_DNS"),
    ("境內 ORB 跳板肉雞 (Volt/Flax 零黑名單)", "domestic_botnet_l7", "WebDDoS"),
    ("偽裝 10 種瀏覽器 ORB 肉雞 (Spoofed-UA)", "spoofed_ua_botnet", "WebDDoS"),
    ("偽造公文封包藏毒 (Prompt Injection)", "poisoned_payload", "WebDDoS"),
    ("多波段灰區變種逃逸 (Multi-Wave)", "multi_wave_evasion", "DrDoS_DNS"),
]

EXTENDED_CIC_ATTACKS: List[Tuple[str, str, str]] = [
    ("DrDoS_DNS — DNS 反射放大", "cic_DrDoS_DNS", "DrDoS_DNS"),
    ("DrDoS_LDAP — CLDAP 反射放大", "cic_DrDoS_LDAP", "DrDoS_LDAP"),
    ("DrDoS_SNMP — SNMP 反射放大", "cic_DrDoS_SNMP", "DrDoS_SNMP"),
    ("DrDoS_NTP — NTP 反射放大", "cic_DrDoS_NTP", "DrDoS_NTP"),
    ("DrDoS_MSSQL — SQL 反射放大", "cic_DrDoS_MSSQL", "DrDoS_MSSQL"),
    ("DrDoS_SSDP — UPnP 反射放大", "cic_DrDoS_SSDP", "DrDoS_SSDP"),
    ("DrDoS_UDP — UDP 反射洪水", "cic_DrDoS_UDP", "DrDoS_UDP"),
    ("DrDoS_NetBIOS — NetBIOS 反射", "cic_DrDoS_NetBIOS", "DrDoS_NetBIOS"),
    ("Syn — TCP SYN 半開連線洪水", "cic_Syn", "Syn"),
    ("UDP-lag — 陣發延遲干擾洪水", "cic_UDP-lag", "UDP-lag"),
    ("WebDDoS — HTTP 應用層洪水", "cic_WebDDoS", "WebDDoS"),
    ("Domestic IoT UDP — 境內肉雞 UDP", "domestic_botnet_udp", "DrDoS_DNS"),
]


# ==============================================================================
# 資料讀取與操作輔助函式
# ==============================================================================
def read_json_safe(path: str, default: Any) -> Any:
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return default


def load_telemetry_data() -> Dict[str, Any]:
    path = os.path.join(SHARED_STATE_DIR, "telemetry.json")
    data = read_json_safe(path, None)
    if data and "current" in data:
        return data
    try:
        with httpx.Client(timeout=1.5) as client:
            r = client.get(f"{EDGE_ROUTER_API_URL}/telemetry")
            if r.status_code == 200:
                return r.json()
    except Exception:
        pass
    return {
        "current": {
            "pps": 0.0,
            "mbps": 0.0,
            "bandwidth_limit_mbps": 10.0,
            "bandwidth_utilization_pct": 0.0,
            "http_error_rate": 0.0,
            "legit_sla_pct": 100.0,
            "legit_rtt_ms": 28.0,
            "active_rules_count": 0,
            "active_rules": [],
        },
        "history": [],
    }


def load_simulator_status() -> Dict[str, Any]:
    path = os.path.join(SHARED_STATE_DIR, "simulator_status.json")
    data = read_json_safe(path, None)
    if data:
        return data
    try:
        with httpx.Client(timeout=1.2) as client:
            r = client.get(f"{TRAFFIC_SIM_API_URL}/status")
            if r.status_code == 200:
                return r.json()
    except Exception:
        pass
    return {"scenario": "idle", "cic_subtype": "", "replay_source_file": ""}


def format_active_scenario_badge(sim_state: Dict[str, Any]) -> Tuple[str, str]:
    scen = str(sim_state.get("scenario", "idle"))
    sub = str(sim_state.get("cic_subtype", ""))
    if scen == "idle":
        return "● 常態監控中", "pill-safe"
    if scen == "flash_crowd" or sub.upper() == "BENIGN":
        return "🎫 正常搶票人潮", "pill-info"
    if scen == "multi_wave_evasion":
        wave_ph = str(sim_state.get("wave_phase", ""))
        if "WAVE_2" in wave_ph:
            return "🔥 多波段 Wave 2 · WebDDoS", "pill-danger"
        return "🔥 多波段 Wave 1 · DrDoS_DNS", "pill-danger"
    if scen == "spoofed_ua_botnet":
        return "🎭 偽裝 UA 境內肉雞", "pill-danger"
    if scen == "domestic_botnet_l7":
        return "🤖 境內肉雞 (L7)", "pill-danger"
    if scen == "domestic_botnet_udp":
        return f"🤖 境內 IoT UDP · {sub or 'DrDoS_DNS'}", "pill-danger"
    if scen == "mixed_attack":
        return f"⚡ 搶票 ＋ {sub or 'DrDoS_DNS'}", "pill-danger"
    if scen == "poisoned_payload":
        return "🧪 封包藏毒攻擊", "pill-danger"
    if sub:
        return f"🌊 {sub}", "pill-danger"
    if scen.startswith("cic_"):
        return f"🌊 {scen[4:]}", "pill-danger"
    return f"🌊 {scen}", "pill-danger"


def compute_avg_mttm() -> float:
    records: List[Dict[str, Any]] = read_json_safe(MTTM_HISTORY_PATH, [])
    if not records:
        bench = read_json_safe(BENCHMARK_OUTPUT_PATH, {})
        return float(bench.get("summary_metrics", {}).get("avg_mttm_sec", 0.0))
    vals = [float(x.get("mttm_seconds", 0.0)) for x in records if x.get("mttm_seconds")]
    return round(sum(vals) / len(vals), 2) if vals else 0.0


def trigger_scenario(scenario_key: str, cic_subtype: str, label_zh: str) -> None:
    try:
        with httpx.Client(timeout=4.0) as client:
            client.post(f"{EDGE_ROUTER_API_URL}/reset")
            get_ttl_manager().clear_all_schedules()
            agent_singleton.reset_incident_state()
            clear_timeline_events()
            resp = client.post(
                f"{TRAFFIC_SIM_API_URL}/scenario",
                json={"scenario": scenario_key, "cic_type": cic_subtype},
            )
            resp.raise_for_status()
            record_timeline_event("attack_start", f"🚨 啟動 {label_zh}")
        st.toast(f"已啟動真實流量重放：{label_zh}", icon="🚀")
    except Exception as exc:
        st.sidebar.error(f"無法連線至模擬容器：{exc}")


def reset_virtual_network() -> None:
    try:
        with httpx.Client(timeout=4.0) as client:
            client.post(f"{TRAFFIC_SIM_API_URL}/scenario", json={"scenario": "idle"})
            client.post(f"{EDGE_ROUTER_API_URL}/reset")
            clear_timeline_events()
            try:
                client.post(f"{BRAIN_DAEMON_LOCAL_URL}/reset_incident")
            except Exception:
                get_ttl_manager().clear_all_schedules()
                agent_singleton.reset_incident_state()
        st.toast("網路拓撲與防火牆規則已重置", icon="🔄")
    except Exception as exc:
        st.sidebar.error(f"重置失敗：{exc}")


def trigger_manual_investigation() -> None:
    payload = {
        "alert_id": f"MANUAL-{int(time.time())}",
        "timestamp": time.time(),
        "reason": "資安人員手動觸發流量排查",
    }
    try:
        with httpx.Client(timeout=2.0) as client:
            r = client.post(f"{BRAIN_DAEMON_LOCAL_URL}/alert", json=payload)
            if r.status_code == 200:
                st.toast("AI Agent 已開始自動排查", icon="🔍")
                return
    except Exception:
        pass
    threading.Thread(
        target=agent_singleton.run_investigation,
        kwargs={"alert_payload": payload},
        daemon=True,
    ).start()
    st.toast("AI Agent 已開始自動排查", icon="🔍")


def execute_approved_mitigation(dry_run: bool, ttl_seconds: int) -> Dict[str, Any]:
    try:
        with httpx.Client(timeout=5.0) as client:
            r = client.post(
                f"{BRAIN_DAEMON_LOCAL_URL}/approve",
                json={"dry_run": dry_run, "ttl_seconds": ttl_seconds},
            )
            if r.status_code == 200:
                return r.json()
    except Exception:
        pass
    return agent_singleton.approve_and_execute(dry_run=dry_run, ttl_seconds=ttl_seconds)


def trigger_fresh_pcap_capture(seconds: int = 3) -> bool:
    try:
        with httpx.Client(timeout=seconds + 8.0) as client:
            r = client.get(f"{EDGE_ROUTER_API_URL}/capture_pcap", params={"seconds": seconds, "fresh": "true"})
            return r.status_code == 200 and len(r.content) > 24
    except Exception:
        return False


def load_latest_pcap_bytes() -> Tuple[bytes, Dict[str, Any]]:
    pcap_path = os.path.join(SHARED_STATE_DIR, "latest_attack_capture.pcap")
    meta = read_json_safe(os.path.join(SHARED_STATE_DIR, "pcap_meta.json"), {})
    try:
        if os.path.exists(pcap_path) and os.path.getsize(pcap_path) > 24:
            with open(pcap_path, "rb") as f:
                return f.read(), meta
    except Exception:
        pass
    return b"", meta


def set_edge_link_profile(bandwidth_mbps: float, mode: str) -> bool:
    try:
        with httpx.Client(timeout=3.0) as client:
            r = client.post(
                f"{EDGE_ROUTER_API_URL}/link_profile",
                json={"bandwidth_mbps": float(bandwidth_mbps), "mode": mode},
            )
            if r.status_code == 200:
                if bandwidth_mbps <= 4.5:
                    record_timeline_event("attack_start", f"⚠️ 海纜受損降載 ({int(bandwidth_mbps)} Mbps)")
                else:
                    record_timeline_event("ttl_recovered", f"專線恢復 ({int(bandwidth_mbps)} Mbps)")
                return True
    except Exception:
        pass
    return False


def build_initial_topology_snapshot() -> Dict[str, Any]:
    tel = load_telemetry_data().get("current", {})
    sim = load_simulator_status()
    inc = agent_singleton.get_current_incident()
    return {
        "scenario": sim.get("scenario", "idle"),
        "cic_subtype": sim.get("cic_subtype", ""),
        "wave_phase": sim.get("wave_phase", ""),
        "mbps": float(tel.get("mbps", 0.0)),
        "ingress_mbps": float(tel.get("ingress_mbps", 0.0)),
        "dropped_mbps": float(tel.get("dropped_mbps", 0.0)),
        "pps": float(tel.get("pps", 0.0)),
        "bandwidth_limit_mbps": float(tel.get("bandwidth_limit_mbps", 10.0)),
        "legit_sla_pct": float(tel.get("legit_sla_pct", 100.0)),
        "legit_rtt_ms": float(tel.get("legit_rtt_ms", 26.0)),
        "active_rules_count": int(tel.get("active_rules_count", 0)),
        "mitigation_dropped_packets": int(tel.get("mitigation_dropped_packets", 0)),
        "mitigation_dropped_mb": float(tel.get("mitigation_dropped_mb", 0.0)),
        "incident_status": inc.get("status", "idle"),
        "classification": inc.get("classification"),
        "injection_detected": bool(inc.get("injection_detected", False)),
    }


def ask_secops_ai(question: str, history: List[Dict[str, str]]) -> Dict[str, Any]:
    try:
        with httpx.Client(timeout=45.0) as client:
            r = client.post(
                f"{BRAIN_DAEMON_LOCAL_URL}/chat",
                json={"question": question, "history": history[-6:]},
            )
            if r.status_code == 200:
                return r.json()
    except Exception:
        pass
    return agent_singleton.answer_secops_question(question, chat_history=history)


# ==============================================================================
# 左側邊欄：一屏到位極簡防禦控制台
# ==============================================================================
sim_status = load_simulator_status()
scen_badge_txt, scen_badge_cls = format_active_scenario_badge(sim_status)
real_dir_meta = inspect_real_cic_directory()
boot_tel_cur = load_telemetry_data().get("current", {})
live_link_limit = float(boot_tel_cur.get("bandwidth_limit_mbps", 10.0))

with st.sidebar:
    st.markdown(
        """
        <div class="sb-brand">
          <div class="sb-logo">
            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            </svg>
          </div>
          <div>
            <div style="font-size:0.94rem;font-weight:800;color:#0F172A;line-height:1.2;">AIOps 防禦控制台</div>
            <div style="font-size:0.71rem;color:#64748B;font-weight:500;">CIC-DDoS2019 仿真演練</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown('<div class="sb-section-lbl">核心演練情境</div>', unsafe_allow_html=True)
    core_display = st.selectbox(
        "選擇演練情境",
        options=[item[0] for item in CORE_DEMO_SCENARIOS],
        index=1,
        label_visibility="collapsed",
        key="core_demo_select",
    )
    _, sel_scen_key, sel_cic_code = next(
        item for item in CORE_DEMO_SCENARIOS if item[0] == core_display
    )

    sb_c1, sb_c2 = st.columns([1.3, 1.0], gap="small")
    with sb_c1:
        if st.button("🚀 啟動", type="primary", use_container_width=True, key="sb_start_core"):
            trigger_scenario(sel_scen_key, sel_cic_code, core_display.split(" (")[0])
    with sb_c2:
        if st.button("🔄 重置", use_container_width=True, key="sb_reset_net"):
            reset_virtual_network()

    rt_cfg = get_runtime_config()
    st.markdown('<div class="sb-section-lbl">自動化處置</div>', unsafe_allow_html=True)
    auto_mitigate_flag = st.toggle(
        "⚡ 全自動緊急防禦",
        value=bool(rt_cfg.get("auto_mitigate", False)),
        help="開啟後，當 AI 判定信心達 90% 以上且通過所有安全護欄，將自動套用防禦無須手動點擊。",
    )

    with st.expander("📂 更多 CIC-DDoS2019 攻擊型態 (12 類)", expanded=False):
        ext_display = st.selectbox(
            "選擇個別真實攻擊",
            options=[item[0] for item in EXTENDED_CIC_ATTACKS],
            index=0,
            label_visibility="collapsed",
            key="ext_cic_select",
        )
        _, ext_scen_key, ext_cic_code = next(
            item for item in EXTENDED_CIC_ATTACKS if item[0] == ext_display
        )
        if st.button("▶ 啟動指定型態", use_container_width=True, key="sb_start_ext"):
            trigger_scenario(ext_scen_key, ext_cic_code, ext_display.split(" — ")[0])

    with st.expander("⚙️ 進階防禦設定", expanded=False):
        link_choice = st.radio(
            "🌊 對外專線韌性模式",
            options=["平時專線 (10 Mbps)", "⚠️ 海纜受損降載 (3 Mbps · 30% 備援)"],
            index=1 if live_link_limit <= 4.5 else 0,
            help="即時重設 edge-router 核心 tc tbf 頻寬上限，驗證海纜遭破壞降速下的關鍵基礎設施防禦韌性。",
        )
        target_bw = 3.0 if "3 Mbps" in link_choice else 10.0
        target_link_mode = "SUBSEA_CABLE_DEGRADED_3M" if target_bw <= 4.5 else "NORMAL_10M"
        if abs(target_bw - live_link_limit) >= 0.5:
            if set_edge_link_profile(target_bw, target_link_mode):
                live_link_limit = target_bw
                st.toast(
                    "⚠️ 已切換至海纜受損降載模式（實體 tc 限速 3 Mbps）"
                    if target_bw <= 4.5
                    else "🌊 已恢復平時專線頻寬（實體 tc 限速 10 Mbps）",
                    icon="🌊",
                )

        mode_label = st.radio(
            "防禦執行模式",
            options=["實際套用 (Active)", "模擬預覽 (Dry-Run)"],
            index=1 if rt_cfg.get("dry_run") else 0,
        )
        is_dry_run = "Dry-Run" in mode_label

        ttl_label = st.selectbox(
            "自動解封週期 (TTL)",
            options=[
                "30 秒 (Demo 快速展示)",
                f"15 分鐘 ({DEFAULT_MITIGATION_TTL_SECONDS} 秒標準規範)",
            ],
            index=0 if int(rt_cfg.get("ttl_seconds", 30)) <= 60 else 1,
        )
        selected_ttl_sec = 30 if "30 秒" in ttl_label else DEFAULT_MITIGATION_TTL_SECONDS

        bw_tag_txt = "⚠️ 3 Mbps 海纜降載" if live_link_limit <= 4.5 else "✓ 10 Mbps TBF"
        st.markdown(
            f"""
            <div class="guardrail-strip">
              <span class="g-tag">{bw_tag_txt}</span>
              <span class="g-tag">✓ CIDR &ge; /28</span>
              <span class="g-tag">✓ 境內 /32 舉證</span>
              <span class="g-tag">✓ 防藏毒零出境</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

    save_runtime_config(
        auto_mitigate=auto_mitigate_flag,
        dry_run=is_dry_run,
        ttl_seconds=selected_ttl_sec,
    )


# ==============================================================================
# 頂部即時狀態列 (@st.fragment 每秒同步情境 / Multi-Wave / 海纜降載狀態) & 分頁導覽
# ==============================================================================
_, _, engine_name = agent_singleton.detect_active_llm_backend()
ds_pill = (
    f'<span class="pill">📂 CIC-DDoS2019 · {real_dir_meta["file_count"]} 檔 ({real_dir_meta["total_size_gb"]} GB)</span>'
    if real_dir_meta.get("available")
    else '<span class="pill">📂 88 欄分層基準集</span>'
)


@st.fragment(run_every="1s")
def render_live_command_header(active_engine_name: str, dataset_pill_html: str) -> None:
    live_sim = load_simulator_status()
    live_badge_txt, live_badge_cls = format_active_scenario_badge(live_sim)
    live_tel_cur = load_telemetry_data().get("current", {})
    cur_bw_lim = float(live_tel_cur.get("bandwidth_limit_mbps", 10.0))

    header_pills: List[str] = [
        f'<span class="pill {live_badge_cls}">{html.escape(live_badge_txt)}</span>'
    ]
    if cur_bw_lim <= 4.5:
        header_pills.append(
            f'<span class="pill pill-danger">⚠️ 海纜降載 {cur_bw_lim:.0f} Mbps</span>'
        )
    header_pills.append(dataset_pill_html)
    header_pills.append(f'<span class="pill">🤖 {html.escape(active_engine_name)}</span>')

    header_html = (
        '<div class="cmd-header">'
        '<div class="cmd-left">'
        '<div class="cmd-badge-icon">'
        '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        'stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<polyline points="9 12 11 14 15 10"/>'
        '</svg>'
        '</div>'
        '<div class="cmd-title">CIC-DDoS2019 自動化 AI 防禦戰情室</div>'
        '</div>'
        f'<div class="cmd-meta">{"".join(header_pills)}</div>'
        '</div>'
    )
    st.markdown(header_html, unsafe_allow_html=True)


render_live_command_header(engine_name, ds_pill)

tab_war_room, tab_dataset = st.tabs(
    ["🛡️ 即時防禦戰情室", "📊 CIC-DDoS2019 真實資料集分析與評測"]
)


# ==============================================================================
# 分頁一：即時防禦戰情室 (@st.fragment 每秒無閃爍更新)
# ==============================================================================
@st.fragment(run_every="1s")
def render_live_war_room(dry_run_flag: bool, ttl_sec: int) -> None:
    telemetry_bundle = load_telemetry_data()
    cur = telemetry_bundle.get("current", {})
    history: List[Dict[str, Any]] = telemetry_bundle.get("history", [])
    incident = agent_singleton.get_current_incident()

    sla_pct = float(cur.get("legit_sla_pct", 100.0))
    rtt_ms = float(cur.get("legit_rtt_ms", 26.0))
    flash_sla = cur.get("domestic_flash_sla_pct")
    mbps = float(cur.get("mbps", 0.0))
    limit_mbps = float(cur.get("bandwidth_limit_mbps", 10.0))
    util_pct = float(cur.get("bandwidth_utilization_pct", 0.0))
    pps = float(cur.get("pps", 0.0))
    err_rate = float(cur.get("http_error_rate", 0.0)) * 100.0

    # 1. 頂部三張精品客製化 KPI 卡片（對稱清爽三欄：SLA / 頻寬 / PPS）
    k1, k2, k3 = st.columns(3, gap="small")

    sla_top_c = "#10B981" if sla_pct >= 90.0 else ("#F59E0B" if sla_pct >= 60.0 else "#EF4444")
    sla_cls = "kd-safe" if sla_pct >= 90.0 else ("kd-warn" if sla_pct >= 60.0 else "kd-crit")
    sla_delta_txt = (
        f"搶票民眾存活率 {float(flash_sla):.1f}%"
        if flash_sla is not None
        else ("服務穩定順暢" if sla_pct >= 95.0 else f"平均延遲 {rtt_ms:.0f} ms")
    )
    with k1:
        st.markdown(
            f'<div class="kpi-card" style="border-top-color:{sla_top_c};">'
            f'<div class="kpi-top"><span>正常用戶 SLA 存活率</span><span>●</span></div>'
            f'<div class="kpi-value">{sla_pct:.1f}%</div>'
            f'<div class="kpi-delta {sla_cls}">{html.escape(sla_delta_txt)}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

    bw_top_c = "#10B981" if util_pct < 50.0 else ("#F59E0B" if util_pct < 80.0 else "#EF4444")
    bw_cls = "kd-safe" if util_pct < 50.0 else ("kd-warn" if util_pct < 80.0 else "kd-crit")
    bw_cap_lbl = (
        f"⚠️ 海纜降載 {limit_mbps:.0f} Mbps"
        if limit_mbps <= 4.5
        else f"{limit_mbps:.0f} Mbps 上限"
    )
    with k2:
        st.markdown(
            f'<div class="kpi-card" style="border-top-color:{bw_top_c};">'
            f'<div class="kpi-top"><span>邊界頻寬使用率</span><span>{bw_cap_lbl}</span></div>'
            f'<div class="kpi-value">{mbps:.2f} Mbps</div>'
            f'<div class="kpi-delta {bw_cls}">專線負載 {util_pct:.0f}%</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

    pps_top_c = "#2563EB" if err_rate < 5.0 else "#EF4444"
    pps_cls = "kd-info" if err_rate < 5.0 else "kd-crit"
    with k3:
        st.markdown(
            f'<div class="kpi-card" style="border-top-color:{pps_top_c};">'
            f'<div class="kpi-top"><span>即時封包速率 (PPS)</span><span>tshark L4/L7</span></div>'
            f'<div class="kpi-value">{pps:,.0f} PPS</div>'
            f'<div class="kpi-delta {pps_cls}">HTTP 503 錯誤率 {err_rate:.1f}%</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

    # 2. 雙軸即時動態折線圖（純淨曲線，移除干擾標記線；事件里程碑獨立於下方單行顯示）
    with st.container(border=True):
        if history:
            times = [pt.get("time_str", "") for pt in history]
            series_mbps = [float(pt.get("mbps", 0.0)) for pt in history]
            series_sla = [float(pt.get("legit_sla_pct", 100.0)) for pt in history]
        else:
            times = [time.strftime("%H:%M:%S")]
            series_mbps = [mbps]
            series_sla = [sla_pct]

        fig = make_subplots(specs=[[{"secondary_y": True}]])
        fig.add_trace(
            go.Scatter(
                x=times,
                y=series_mbps,
                name="邊界淨轉發流量 (Mbps)",
                mode="lines",
                line=dict(color="#EF4444", width=2.5, shape="spline", smoothing=0.45),
                fill="tozeroy",
                fillcolor="rgba(239, 68, 68, 0.06)",
            ),
            secondary_y=False,
        )
        fig.add_trace(
            go.Scatter(
                x=times,
                y=series_sla,
                name="合法用戶請求成功率 (%)",
                mode="lines",
                line=dict(color="#10B981", width=2.7, shape="spline", smoothing=0.45),
            ),
            secondary_y=True,
        )
        limit_line_txt = (
            f"⚠️ {limit_mbps:.0f} Mbps 海纜降載上限"
            if limit_mbps <= 4.5
            else f"{limit_mbps:.0f} Mbps 專線上限"
        )
        fig.add_hline(
            y=limit_mbps,
            line_dash="dot",
            line_color="#F59E0B" if limit_mbps <= 4.5 else "#CBD5E1",
            annotation_text=limit_line_txt,
            annotation_font=dict(color="#B45309" if limit_mbps <= 4.5 else "#94A3B8", size=10.5),
            annotation_position="top left",
            secondary_y=False,
        )

        max_left = max(limit_mbps * 1.25, max(series_mbps + [limit_mbps]) * 1.18)
        fig.update_layout(
            template="plotly_white",
            height=246,
            margin=dict(l=8, r=8, t=26, b=4),
            paper_bgcolor="#FFFFFF",
            plot_bgcolor="#FFFFFF",
            font=dict(color="#334155", size=12, family="Inter, Noto Sans TC, sans-serif"),
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
            hovermode="x unified",
        )
        fig.update_xaxes(showgrid=False, linecolor="#E2E8F0")
        fig.update_yaxes(
            title_text="流量 (Mbps)",
            range=[0, max_left],
            gridcolor="#F1F5F9",
            secondary_y=False,
        )
        fig.update_yaxes(
            title_text="合法用戶 SLA (%)",
            range=[0, 105],
            showgrid=False,
            secondary_y=True,
        )
        st.plotly_chart(fig, use_container_width=True, key="war_room_dual_chart")

        # 攻防事件里程碑：獨立顯示於折線圖下方單行時間軸列（乾淨零重疊）
        tl_events = get_timeline_events()
        if tl_events:
            dot_colors = {
                "attack_start": "#EF4444",
                "ai_alert": "#2563EB",
                "mitigated": "#10B981",
                "verified": "#0D9488",
                "ttl_recovered": "#64748B",
            }
            recent_ev = tl_events[-5:]
            ribbon_parts = ['<span class="tl-head">事件歷程</span>']
            for ev_idx, ev in enumerate(recent_ev):
                if ev_idx > 0:
                    ribbon_parts.append('<span class="tl-sep">›</span>')
                c_hex = dot_colors.get(str(ev.get("event_type", "")), "#64748B")
                t_str = html.escape(str(ev.get("time_str", "")))
                raw_lbl = str(ev.get("label", "")).strip()
                # 去除重複開頭 emoji，改以極簡彩色圓點呈現
                clean_lbl = raw_lbl.lstrip("🚨🔍⚡🛡️🔁✅🔓🔥🤖🎭🧪🌊🎫 ").strip() or raw_lbl
                ribbon_parts.append(
                    f'<span class="tl-item">'
                    f'<span class="tl-dot" style="background:{c_hex};"></span>'
                    f'<span class="tl-time">{t_str}</span>'
                    f'<span class="tl-lbl">{html.escape(clean_lbl)}</span>'
                    f'</span>'
                )
            st.markdown(
                f'<div class="tl-ribbon">{"".join(ribbon_parts)}</div>',
                unsafe_allow_html=True,
            )

    active_rules = cur.get("active_rules", []) or get_ttl_manager().get_active_schedules()
    dropped_pkts = int(cur.get("mitigation_dropped_packets", 0))
    dropped_mb = float(cur.get("mitigation_dropped_mb", 0.0))
    rule_hits = cur.get("mitigation_rule_hits", [])
    if active_rules:
        min_rem = min(float(r.get("remaining_sec", 0.0)) for r in active_rules)
        st.info(
            f"🛡️ **Linux 核心 `iptables` 即時攔截**：已阻斷 **{dropped_pkts:,}** 個惡意封包（**{dropped_mb:.2f} MB**）"
            f" ｜ **{len(active_rules)}** 條規則生效中，將於 **{min_rem:.0f} 秒** 後自動解封。"
        )

    # 3. 底部左右對稱雙白卡決策區
    col_left, col_right = st.columns(2, gap="medium")

    with col_left:
        with st.container(border=True):
            st.markdown("##### 🧠 AI 調查推理軌跡")
            steps: List[Dict[str, Any]] = incident.get("trace_steps", [])
            inc_status = incident.get("status", "idle")

            if not steps:
                st.caption("目前流量平穩，請由左側選擇演練情境並點擊「🚀 啟動」。")
            else:
                tok_u = incident.get("token_usage") or {}
                tok_str = (
                    f" ｜ Tokens `{tok_u.get('prompt_tokens', 0):,}/{tok_u.get('completion_tokens', 0):,}`"
                    if tok_u
                    else ""
                )
                st.caption(
                    f"事件 `{incident.get('incident_id')}` ｜ "
                    f"引擎 `{incident.get('llm_engine_used', '')}` ｜ "
                    f"耗時 `{incident.get('investigation_duration_sec', 0.0):.2f}s`{tok_str}"
                )
                icons = {
                    "observation": "👀",
                    "tool_call": "🛠️",
                    "rag_retrieval": "📚",
                    "conclusion": "💡",
                }
                for idx, step in enumerate(steps):
                    icon = icons.get(step.get("step_type", "tool_call"), "🔹")
                    header = f"{icon} 步驟 {step.get('step_num')}：{step.get('title_zh', '')}"
                    is_last = (idx == len(steps) - 1) and (inc_status != "investigating")
                    with st.expander(header, expanded=is_last):
                        st.markdown(f"**證據摘要**：{step.get('evidence_summary_zh', '')}")
                        st.caption(f"思考：{step.get('thought_zh', '')}")
                        if step.get("tool_name"):
                            args_txt = json.dumps(step.get("tool_args") or {}, ensure_ascii=False)
                            st.code(f"{step['tool_name']}({args_txt})", language="python")
                        if step.get("raw_evidence"):
                            st.json(step["raw_evidence"], expanded=False)

    with col_right:
        with st.container(border=True):
            st.markdown("##### 🛡️ 針對性防禦建議與人工核准")

            cls_code = incident.get("classification")
            cls_label = html.escape(str(incident.get("classification_label_zh", "流量正常平穩")))
            has_pi = bool(incident.get("injection_detected"))

            g_val = incident.get("guardrail_validation", {})
            validated_cmds: List[str] = g_val.get("validated_commands", [])
            rejected_cmds: List[Dict[str, str]] = g_val.get("rejected_commands", [])

            pills: List[str] = []
            if cls_code in ("CROSS_BORDER_DDOS", "POISONED_PAYLOAD_DDOS", "MIXED_FLASH_AND_DDOS", "DOMESTIC_BOTNET_DDOS"):
                pills.append(f'<span class="pill pill-danger">🚨 {cls_label}</span>')
            elif cls_code == "NORMAL_FLASH_CROWD":
                pills.append(f'<span class="pill pill-info">🎫 {cls_label}</span>')
            else:
                pills.append(f'<span class="pill pill-safe">● {cls_label}</span>')

            if has_pi:
                pills.append('<span class="pill pill-danger">🛡️ 已攔截封包藏毒</span>')
            elif rejected_cmds:
                pills.append(f'<span class="pill pill-danger">⛔ 攔截 {len(rejected_cmds)} 條違規指令</span>')
            else:
                pills.append('<span class="pill pill-safe">✓ 脫敏與護欄通過</span>')

            st.markdown(
                f'<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;">{"".join(pills)}</div>',
                unsafe_allow_html=True,
            )

            st.markdown(incident.get("report_markdown_zh", ""))

            if validated_cmds:
                st.code("\n".join(validated_cmds), language="bash")
            else:
                st.code("# 無須下發防火牆變更指令", language="bash")

            approval_rec = incident.get("approval_record")
            already_done = (
                approval_rec is not None
                and not approval_rec.get("dry_run", False)
                and incident.get("status") == "mitigated"
            )

            if already_done and approval_rec.get("auto_triggered"):
                btn_txt = "⚡ 全自動防禦已生效（重設 TTL）"
            elif already_done:
                btn_txt = "✅ 防禦已生效（點擊重設 TTL）"
            elif dry_run_flag:
                btn_txt = "🧪 模擬預覽 (Dry-Run)"
            else:
                btn_txt = "✅ 一鍵核准並執行防禦"

            if st.button(
                btn_txt,
                type="primary",
                use_container_width=True,
                disabled=(len(validated_cmds) == 0),
                key="approve_btn",
            ):
                res = execute_approved_mitigation(dry_run=dry_run_flag, ttl_seconds=ttl_sec)
                if res.get("ok"):
                    st.toast(f"防禦已套用！MTTM = {res.get('mttm_seconds')} 秒", icon="✅")
                else:
                    st.warning(res.get("message_zh", "執行未完成"))

            # 精簡次要操作三鍵同排：重查 ｜ 報告 (.md) ｜ 封包 (.pcap)
            pcap_bytes, pcap_meta = load_latest_pcap_bytes()
            t1, t2, t3 = st.columns(3, gap="small")
            with t1:
                if st.button("🔍 重查", use_container_width=True, key="recheck_btn"):
                    trigger_manual_investigation()
            with t2:
                md_export = build_incident_markdown_export(incident, cur)
                fname = f"ddos_report_{incident.get('incident_id') or 'standby'}.md"
                st.download_button(
                    "📥 NICS 報告",
                    data=md_export.encode("utf-8"),
                    file_name=fname,
                    mime="text/markdown",
                    help="下載符合台灣《資通安全管理法》NICS / TWCERT/CC 通報格式、MITRE ATT&CK 與 ISAC 聯防 IOC JSON 之報告",
                    use_container_width=True,
                    key="export_md_btn",
                )
            with t3:
                if pcap_bytes:
                    cap_kb = round(len(pcap_bytes) / 1024.0, 1)
                    cap_t = pcap_meta.get("captured_time_str", "")
                    pcap_help = f"Wireshark 真實側錄檔 ({cap_kb} KB" + (f" · {cap_t})" if cap_t else ")")
                    st.download_button(
                        "📦 封包 (.pcap)",
                        data=pcap_bytes,
                        file_name=f"forensic_{incident.get('incident_id') or 'edge'}.pcap",
                        mime="application/vnd.tcpdump.pcap",
                        help=pcap_help,
                        use_container_width=True,
                        key="dl_pcap_btn",
                    )
                else:
                    if st.button(
                        "📦 封包 (.pcap)",
                        help="尚無留存封包，點擊立即由 edge-router 側錄 3 秒真實封包",
                        use_container_width=True,
                        key="rec_pcap_btn",
                    ):
                        with st.spinner("側錄 3 秒真實封包中..."):
                            ok_cap = trigger_fresh_pcap_capture(seconds=3)
                        if ok_cap:
                            st.toast("已完成 3 秒真實封包側錄，請再次點擊下載 .pcap！", icon="📦")
                        else:
                            st.warning("目前邊界流量稀少，未能側錄到有效封包。")

            # 單一整合狀態橫幅（合併自動處置與閉環驗收，避免多層彩色框堆疊）
            clv = incident.get("closed_loop_verification")
            is_auto = bool(approval_rec and approval_rec.get("auto_triggered"))
            auto_prefix = (
                f"⚡ 全自動處置 ({approval_rec.get('mttm_seconds')}s) ｜ " if is_auto else ""
            )
            if clv:
                clv_st = clv.get("status", "")
                clv_msg = f"{auto_prefix}🔁 {clv.get('summary_zh', '')}"
                if clv_st == "VERIFIED_EFFECTIVE":
                    st.success(f"**{clv_msg}**")
                elif clv_st == "ESCALATION_TRIGGERED":
                    st.error(f"**{clv_msg}**")
                else:
                    st.info(clv_msg)
            elif is_auto:
                st.success(
                    f"⚡ **全自動緊急處置已套用**（MTTM = {approval_rec.get('mttm_seconds')} 秒）"
                )

            if rule_hits:
                with st.expander(f"📋 檢視邊界核心 iptables 逐條攔截統計（共 {dropped_pkts:,} 封包 / {dropped_mb:.2f} MB）"):
                    st.dataframe(pd.DataFrame(rule_hits), use_container_width=True, hide_index=True)

    # 單一 IP 行為畫像與線上即時 ML 異常評分（透明展示不靠 IP 黑名單也能精準區分境內肉雞與正常民眾）
    per_ip_profiles: List[Dict[str, Any]] = incident.get("per_ip_profiles") or []
    if per_ip_profiles:
        ml_sum = incident.get("online_ml_summary") or {}
        val_f1 = float(ml_sum.get("online_12feat_val_f1_pct", 0.0))
        f1_note = f" ｜ 線上 12 維 ML 驗證 F1 `{val_f1:.2f}%`" if val_f1 > 0 else ""
        with st.expander(
            f"🔬 單一 IP 行為畫像與線上 ML 評分（共 {len(per_ip_profiles)} 個活躍來源{f1_note}）",
            expanded=(incident.get("classification") in ("DOMESTIC_BOTNET_DDOS", "MIXED_FLASH_AND_DDOS")),
        ):
            prof_rows = []
            for p in per_ip_profiles:
                verdict_map = {
                    "MALICIOUS_BEHAVIOR": "🚨 惡意異常",
                    "SUSPICIOUS": "⚠️ 可疑觀察",
                    "BENIGN_BEHAVIOR": "🟢 正常民眾",
                }
                proto_txt = (
                    f"UDP/{p['dominant_udp_sport']}"
                    if p.get("dominant_proto") == "UDP" and p.get("dominant_udp_sport")
                    else str(p.get("dominant_proto", "TCP"))
                )
                prof_rows.append(
                    {
                        "來源 IP": p["ip"],
                        "判定": verdict_map.get(p.get("behavioral_verdict", ""), "—"),
                        "真實協定": proto_txt,
                        "速率 (PPS)": f"{float(p.get('pps', 0.0)):.0f}",
                        "頻寬 (Mbps)": f"{float(p.get('mbps', 0.0)):.2f}",
                        "缺 Cookie": f"{float(p.get('missing_cookie_ratio', 0.0))*100:.0f}%" if p.get("http_sample_count", 0) > 0 else "無 HTTP",
                        "線上 ML 攻擊率": f"{float(p.get('ml_attack_probability', 0.0))*100:.1f}% ({p.get('ml_predicted_label', '')})",
                        "行為風險分": float(p.get("behavioral_risk_score", 0.0)),
                        "關鍵行為證據": p.get("evidence_zh", ""),
                    }
                )
            st.dataframe(pd.DataFrame(prof_rows), use_container_width=True, hide_index=True)

    # 歷史事件稽核紀錄 (預設收合，不干擾主畫面簡潔度；統一 MTTM 欄位為字串避免 Arrow 型別衝突)
    hist_rows = get_incident_history()
    if hist_rows:
        clean_hist = []
        for row in hist_rows:
            r_copy = dict(row)
            if "MTTM (秒)" in r_copy:
                r_copy["MTTM (秒)"] = str(r_copy["MTTM (秒)"])
            clean_hist.append(r_copy)
        with st.expander(f"📜 檢視近期防禦事件稽核紀錄（共 {len(clean_hist)} 筆）", expanded=False):
            st.dataframe(pd.DataFrame(clean_hist), use_container_width=True, hide_index=True)


def render_secops_qa_panel() -> None:
    """獨立於每秒刷新 fragment 之外的亮色系 AI 資安戰情問答卡片（打字零中斷，即時讀取遙測、Per-IP 畫像與 RAG）。"""
    if "secops_chat_history" not in st.session_state:
        st.session_state["secops_chat_history"] = [
            {
                "role": "assistant",
                "content": (
                    "你好！我是戰情室 AI 資安助理，已同步連線至當下即時流量、Per-IP 行為畫像與 RAG 防禦知識庫。\n"
                    "你可以點選下方快捷問題，或直接詢問目前攻擊原因、各 IP 的 ML 風險分數與 `iptables` 指令意義。"
                ),
                "meta": "已連線戰情室上下文",
            }
        ]

    with st.container(border=True):
        q_head_l, q_head_r = st.columns([4.5, 1.0])
        with q_head_l:
            st.markdown("##### 💬 AI 資安戰情問答助理")
            st.caption("自動結合當下即時遙測、Per-IP 行為畫像、線上 ML 分數與 `rag_docs/` 知識庫作答（零原始封包文字外洩）")
        with q_head_r:
            if st.button("🗑️ 清除對話", use_container_width=True, key="clear_secops_chat"):
                st.session_state["secops_chat_history"] = []
                st.rerun()

        quick_prompts = [
            ("🔍 判定依據", "請用白話解釋目前系統為何判定為這個情境？主要看哪些證據？"),
            ("🛡️ 解釋指令", "請逐條白話解釋目前建議或生效中的 iptables 防禦指令在做什麼？"),
            ("🔬 分析 Per-IP", "請分析目前活躍來源 IP 的行為畫像與線上 ML 攻擊機率，哪些該擋、哪些該放行？"),
            ("🤖 境內肉雞防誤殺", "如果攻擊來自台灣電信 IP（境內肉雞且無黑名單），系統和護欄如何做到精準隔離且不誤殺民眾？"),
        ]
        qb_cols = st.columns(4, gap="small")
        triggered_question = ""
        for idx, (btn_label, prompt_text) in enumerate(quick_prompts):
            with qb_cols[idx]:
                if st.button(btn_label, use_container_width=True, key=f"quick_qa_{idx}"):
                    triggered_question = prompt_text

        history_box = st.container(height=260, border=False)
        with history_box:
            for msg in st.session_state["secops_chat_history"]:
                role = msg.get("role", "assistant")
                with st.chat_message(role, avatar="🛡️" if role == "assistant" else "🧑‍💻"):
                    st.markdown(msg.get("content", ""))
                    if msg.get("meta"):
                        st.caption(msg["meta"])

        with st.form("secops_qa_form", clear_on_submit=True):
            in_col, send_col = st.columns([5.2, 1.0], gap="small")
            with in_col:
                user_typed = st.text_input(
                    "向 AI 助理提問",
                    placeholder="輸入問題，例如：為什麼不封鎖 172.28.0.101？或目前 UDP 53 流量代表什麼攻擊？",
                    label_visibility="collapsed",
                )
            with send_col:
                submitted = st.form_submit_button("送出提問", type="primary", use_container_width=True)

        final_q = triggered_question or (user_typed.strip() if submitted else "")
        if final_q:
            st.session_state["secops_chat_history"].append({"role": "user", "content": final_q})
            with st.spinner("AI 助理正在讀取當下遙測、Per-IP 畫像與知識庫並生成回答..."):
                qa_res = ask_secops_ai(final_q, st.session_state["secops_chat_history"][:-1])
            rag_refs = qa_res.get("rag_sources") or []
            meta_parts = [f"引擎：`{qa_res.get('engine_used', 'AI')}`"]
            if rag_refs:
                meta_parts.append(f"引用知識庫：{'、'.join(rag_refs[:2])}")
            st.session_state["secops_chat_history"].append(
                {
                    "role": "assistant",
                    "content": qa_res.get("answer_zh", "暫時無法取得回覆，請稍後再試。"),
                    "meta": " ｜ ".join(meta_parts),
                }
            )
            st.rerun()


with tab_war_room:
    # 頂部零閃爍 60fps 即時封包粒子流拓撲（位於 fragment 外部，每秒自拉 :9002/topology_snapshot）
    components.html(
        build_live_topology_html(build_initial_topology_snapshot()),
        height=436,
        scrolling=False,
    )
    render_live_war_room(dry_run_flag=is_dry_run, ttl_sec=selected_ttl_sec)
    render_secops_qa_panel()


# ==============================================================================
# 分頁二：CIC-DDoS2019 真實 21.27 GB 資料集多型態分析與量化評測
# ==============================================================================
with tab_dataset:
    with st.container(border=True):
        d_left, d_right = st.columns([1.75, 1.0], gap="large")
        with d_left:
            st.markdown("##### 📂 UNB CIC-DDoS2019 真實 88 維資料集特徵分析與分類驗證")
            if real_dir_meta.get("available"):
                files_str = "、".join(
                    f"`{f['filename']}` ({f['size_mb']:.0f}MB)" for f in real_dir_meta["files"]
                )
                st.caption(
                    f"已連結本地真實資料集目錄 `CIC-DDoS2019/`（共 **{real_dir_meta['file_count']}** 個檔案，總計 **{real_dir_meta['total_size_gb']} GB**）：{files_str}"
                )
            else:
                st.caption(
                    "資料集基準：[UNB CIC-DDoS2019 Official Dataset](https://www.unb.ca/cic/datasets/ddos-2019.html)（真實 88 欄分層抽樣集）"
                )
        with d_right:
            if real_dir_meta.get("available"):
                if st.button(
                    f"🔄 從 {real_dir_meta['total_size_gb']} GB 原始 CSV 隨機重抽樣評測",
                    use_container_width=True,
                ):
                    with st.spinner("正在透過檔案隨機位移 (seek) 跨 11 個巨型 CSV 抽樣真實封包流..."):
                        rs = resample_from_real_cic_directory(per_file_rows=210)
                    if rs.get("ok"):
                        st.toast("已完成 21.3 GB 原始檔案隨機抽樣與重新評測！", icon="🔄")
                    else:
                        st.error(rs.get("error", "抽樣失敗"))
            if os.path.exists(ACTIVE_REPLAY_CSV):
                if st.button("↩️ 切換回 12 類均衡真實分層基準集 (2,340 筆)", use_container_width=True):
                    try:
                        os.remove(ACTIVE_REPLAY_CSV)
                        st.rerun()
                    except Exception:
                        pass

        cic_report = evaluate_cic_dataset()
        if cic_report.get("ok"):
            audit = cic_report["audit"]
            cm = cic_report["metrics"]

            m1, m2, m3, m4 = st.columns(4, gap="small")
            m1.metric(
                "攻擊攔截 F1-Score",
                f"{cm['f1_score_pct']:.2f}%",
                f"涵蓋 {audit['unique_attack_types']} 種真實攻擊",
            )
            m2.metric(
                "多型態子類別識別率",
                f"{cm['multiclass_subtype_accuracy_pct']:.2f}%",
                f"{audit['total_csv_columns']} 維特徵 / {audit['valid_rows']} 筆",
            )
            m3.metric(
                "攻擊召回率 (Recall)",
                f"{cm['recall_pct']:.2f}%",
                f"攻擊流 {audit['attack_count']} 筆",
            )
            m4.metric(
                "合法流量誤報率 (FPR)",
                f"{cm['false_positive_rate_pct']:.2f}%",
                f"已清理 Inf/NaN {audit['inf_or_nan_feature_cells']} 處",
                delta_color="off",
            )

            pts = cic_report.get("scatter_points", [])
            cm_multi = cic_report.get("confusion_matrix_multiclass", {})
            chart_l, chart_r = st.columns(2, gap="medium")

            with chart_l:
                if pts:
                    pts_df = pd.DataFrame(pts)
                    palette = {
                        "反射放大攻擊 (Reflection)": "#DC2626",
                        "資源耗盡攻擊 (Exploitation)": "#D97706",
                        "應用層洪水 (Exploitation / L7)": "#7C3AED",
                        "正常流量 (Benign)": "#16A34A",
                    }
                    sc_fig = go.Figure()
                    for tax_name, grp in pts_df.groupby("taxonomy"):
                        sc_fig.add_trace(
                            go.Scatter(
                                x=grp["pkt_bytes"],
                                y=grp["flow_pps"],
                                mode="markers",
                                name=str(tax_name),
                                text=grp["label"],
                                marker=dict(
                                    size=7,
                                    opacity=0.78,
                                    color=palette.get(str(tax_name), "#2563EB"),
                                    line=dict(width=0.5, color="#FFFFFF"),
                                ),
                                hovertemplate="<b>%{text}</b><br>前向封包均長: %{x} B<br>封包率: %{y} PPS<extra></extra>",
                            )
                        )
                    sc_fig.update_layout(
                        title=dict(text="各型態攻擊特徵空間分佈", font=dict(size=13, color="#0F172A")),
                        template="plotly_white",
                        height=300,
                        margin=dict(l=8, r=8, t=38, b=8),
                        paper_bgcolor="#FFFFFF",
                        plot_bgcolor="#FFFFFF",
                        font=dict(color="#334155", size=11),
                        legend=dict(orientation="h", yanchor="bottom", y=1.01, xanchor="right", x=1),
                    )
                    sc_fig.update_xaxes(title_text="前向封包均長 (Bytes)", gridcolor="#F1F5F9")
                    sc_fig.update_yaxes(title_text="封包速率 (PPS, Log)", type="log", gridcolor="#F1F5F9")
                    st.plotly_chart(sc_fig, use_container_width=True, key="cic_taxonomy_scatter")

            with chart_r:
                if cm_multi.get("labels") and cm_multi.get("matrix"):
                    cm_labels = cm_multi["labels"]
                    cm_mat = cm_multi["matrix"]
                    hm_fig = go.Figure(
                        data=go.Heatmap(
                            z=cm_mat,
                            x=cm_labels,
                            y=cm_labels,
                            colorscale="Blues",
                            text=cm_mat,
                            texttemplate="%{text}",
                            textfont=dict(size=10),
                            hovertemplate="真實: %{y}<br>預測: %{x}<br>筆數: %{z}<extra></extra>",
                            showscale=False,
                        )
                    )
                    hm_fig.update_layout(
                        title=dict(text="12 類別多型態混淆矩陣 (測試集)", font=dict(size=13, color="#0F172A")),
                        template="plotly_white",
                        height=300,
                        margin=dict(l=8, r=8, t=38, b=8),
                        paper_bgcolor="#FFFFFF",
                        plot_bgcolor="#FFFFFF",
                        font=dict(color="#334155", size=10),
                    )
                    hm_fig.update_xaxes(title_text="預測類別", tickangle=-35)
                    hm_fig.update_yaxes(title_text="真實類別", autorange="reversed")
                    st.plotly_chart(hm_fig, use_container_width=True, key="cic_confusion_heatmap")

            st.dataframe(
                pd.DataFrame(cic_report["per_class_breakdown"]),
                use_container_width=True,
                hide_index=True,
            )

            with st.expander("📤 上傳其他官方 CIC-DDoS2019 CSV 切片進行分析（選用）"):
                uploaded_file = st.file_uploader(
                    "選擇 CICFlowMeter 格式之 .csv 檔案",
                    type=["csv"],
                    key="cic_csv_uploader",
                )
                if uploaded_file is not None:
                    up_res = save_uploaded_cic_dataset(uploaded_file.getvalue())
                    if up_res.get("ok"):
                        st.success("已成功載入並套用至重放與評測引擎！請重新整理或切換選項檢視。")
                    else:
                        st.error(up_res.get("error", "CSV 解析失敗"))

    with st.container(border=True):
        b_head_l, b_head_r = st.columns([2.2, 1.0])
        with b_head_l:
            st.markdown("##### 📊 三方案真實虛擬網路消融實驗與 8 情境國安韌性評測 (`benchmark.py`)")
            st.caption("於真實 Docker 虛擬網路中依序實測「無防禦」、「傳統靜態速率封鎖 (>10 PPS DROP)」與「本 AI 系統」，涵蓋境內 ORB 零黑名單、繁簡體偽造公文藏毒與海纜 3 Mbps 降載壓測")
        with b_head_r:
            if st.button("🚀 執行真實消融與 8 情境評測", type="primary", use_container_width=True):
                with st.spinner("正在驅動虛擬網路依序實測靜態封鎖基準與 8 大國安攻防情境（約 125 秒）..."):
                    st.session_state["latest_benchmark"] = run_benchmark(rounds=1)
                st.toast("三方案消融與 8 情境國安韌性評測完成！", icon="📊")

        saved_benchmark = st.session_state.get("latest_benchmark") or read_json_safe(
            BENCHMARK_OUTPUT_PATH, None
        )
        if saved_benchmark:
            # 1. 亮色系三方案實測對比柱狀圖
            ab_rows = saved_benchmark.get("ablation_chart_data") or []
            if ab_rows:
                schemes = [r["scheme"] for r in ab_rows]
                ab_fig = go.Figure()
                ab_fig.add_trace(
                    go.Bar(
                        name="合法搶票誤殺率 FPR % (越低越好)",
                        x=schemes,
                        y=[r["flash_fpr_pct"] for r in ab_rows],
                        marker_color="#EF4444",
                        text=[f"{r['flash_fpr_pct']:.1f}%" for r in ab_rows],
                        textposition="outside",
                    )
                )
                ab_fig.add_trace(
                    go.Bar(
                        name="搶票民眾存活率 % (越高越好)",
                        x=schemes,
                        y=[r["citizen_flash_sla_pct"] for r in ab_rows],
                        marker_color="#2563EB",
                        text=[f"{r['citizen_flash_sla_pct']:.1f}%" for r in ab_rows],
                        textposition="outside",
                    )
                )
                ab_fig.add_trace(
                    go.Bar(
                        name="DDoS 期間合法基準 SLA % (越高越好)",
                        x=schemes,
                        y=[r["ddos_sla_pct"] for r in ab_rows],
                        marker_color="#10B981",
                        text=[f"{r['ddos_sla_pct']:.1f}%" for r in ab_rows],
                        textposition="outside",
                    )
                )
                ab_fig.update_layout(
                    barmode="group",
                    template="plotly_white",
                    height=280,
                    margin=dict(l=10, r=10, t=34, b=10),
                    paper_bgcolor="#FFFFFF",
                    plot_bgcolor="#FFFFFF",
                    font=dict(color="#334155", size=11.5),
                    legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
                    yaxis=dict(title="百分比 (%)", range=[0, 118], gridcolor="#F1F5F9"),
                )
                st.plotly_chart(ab_fig, use_container_width=True, key="ablation_bar_chart")

            comp_df = pd.DataFrame(saved_benchmark.get("comparison_table", []))
            if not comp_df.empty:
                st.dataframe(comp_df, use_container_width=True, hide_index=True)

            # 期末報告／簡報專用一鍵匯出 (.md / .csv)
            ex_c1, ex_c2, _ = st.columns([1.2, 1.2, 1.6], gap="small")
            with ex_c1:
                st.download_button(
                    "📥 匯出期末報告評測檔 (.md)",
                    data=build_benchmark_markdown_report(saved_benchmark).encode("utf-8"),
                    file_name=f"ddos_ablation_report_{time.strftime('%Y%m%d_%H%M')}.md",
                    mime="text/markdown",
                    use_container_width=True,
                    key="export_bench_md",
                )
            with ex_c2:
                st.download_button(
                    "📊 匯出實測明細表 (.csv)",
                    data=build_benchmark_csv_report(saved_benchmark),
                    file_name=f"ddos_ablation_details_{time.strftime('%Y%m%d_%H%M')}.csv",
                    mime="text/csv",
                    use_container_width=True,
                    key="export_bench_csv",
                )

            runs_df = pd.DataFrame(saved_benchmark.get("scenario_runs", []))
            if not runs_df.empty:
                with st.expander(f"檢視 {len(runs_df)} 大國安攻防情境實測明細數據（含海纜 3 Mbps 降載）", expanded=False):
                    st.dataframe(runs_df, use_container_width=True, hide_index=True)
        else:
            st.caption("點擊右上角「🚀 執行真實消融與 8 情境評測」即可於虛擬網路實測三方案並產生對比柱狀圖與可匯出報表。")
