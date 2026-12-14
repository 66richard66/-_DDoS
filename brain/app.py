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
from plotly.subplots import make_subplots

from agent import (
    MTTM_HISTORY_PATH,
    agent_singleton,
    build_incident_markdown_export,
    get_incident_history,
    get_runtime_config,
    save_runtime_config,
)
from benchmark import BENCHMARK_OUTPUT_PATH, run_benchmark
from cic_dataset import (
    ACTIVE_REPLAY_CSV,
    CIC_ATTACK_TAXONOMY,
    evaluate_cic_dataset,
    inspect_real_cic_directory,
    resample_from_real_cic_directory,
    save_uploaded_cic_dataset,
)
from guardrails import DEFAULT_MITIGATION_TTL_SECONDS, get_ttl_manager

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
# 精品亮色極簡設計樣式 (Clean & Crisp Light UI)
# ==============================================================================
st.markdown(
    """
    <style>
    .stApp {
        background-color: #F8FAFC;
        color: #0F172A;
    }
    header[data-testid="stHeader"] {
        background-color: rgba(248, 250, 252, 0.88) !important;
        backdrop-filter: blur(6px);
    }
    /* 隱藏每秒 @st.fragment 自動刷新時右上角不斷閃爍的 Running 狀態干擾 */
    div[data-testid="stStatusWidget"] {
        visibility: hidden;
    }
    .block-container {
        padding-top: 3.6rem !important;
        padding-bottom: 2.0rem !important;
        max-width: 1360px !important;
    }
    section[data-testid="stSidebar"] {
        background-color: #FFFFFF;
        border-right: 1px solid #E2E8F0;
    }
    div[data-testid="stVerticalBlockBorderWrapper"] {
        background-color: #FFFFFF;
        border: 1px solid #E2E8F0 !important;
        border-radius: 12px !important;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
        padding: 4px 8px;
    }
    .top-bar {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 10px;
        margin-bottom: 0.3rem;
    }
    .top-title {
        font-size: 1.35rem;
        font-weight: 800;
        color: #0F172A;
        letter-spacing: -0.2px;
    }
    .top-meta {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
        align-items: center;
    }
    .pill {
        display: inline-flex;
        align-items: center;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.77rem;
        font-weight: 600;
        border: 1px solid #E2E8F0;
        background-color: #FFFFFF;
        color: #334155;
    }
    .pill-safe { background-color: #ECFDF5; color: #047857; border-color: #A7F3D0; }
    .pill-danger { background-color: #FEF2F2; color: #B91C1C; border-color: #FECACA; }
    .pill-info { background-color: #EFF6FF; color: #1D4ED8; border-color: #BFDBFE; }
    button[data-baseweb="tab"] {
        font-weight: 700 !important;
        font-size: 0.92rem !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ==============================================================================
# 對齊本地 CIC-DDoS2019 (10 檔精選真實 88 欄 CSV，已排除 TFTP) 之完整攻擊選單
# ==============================================================================
CIC_SCENARIO_CATALOG: Dict[str, List[Tuple[str, str, str]]] = {
    "1. 反射放大攻擊 (Reflection DrDoS — 8 類真實 CSV)": [
        ("DrDoS_DNS — DNS 反射放大 (DrDoS_DNS.csv)", "cic_DrDoS_DNS", "DrDoS_DNS"),
        ("DrDoS_LDAP — CLDAP 巨型封包反射 (DrDoS_LDAP.csv)", "cic_DrDoS_LDAP", "DrDoS_LDAP"),
        ("DrDoS_SNMP — SNMP GetBulk 反射 (DrDoS_SNMP.csv)", "cic_DrDoS_SNMP", "DrDoS_SNMP"),
        ("DrDoS_NTP — NTP monlist 反射放大 (DrDoS_NTP.csv)", "cic_DrDoS_NTP", "DrDoS_NTP"),
        ("DrDoS_MSSQL — SQL MC-SQLR 反射 (DrDoS_MSSQL.csv)", "cic_DrDoS_MSSQL", "DrDoS_MSSQL"),
        ("DrDoS_SSDP — UPnP 設備反射 (DrDoS_SSDP.csv)", "cic_DrDoS_SSDP", "DrDoS_SSDP"),
        ("DrDoS_UDP — UDP 放大反射洪水 (DrDoS_UDP.csv)", "cic_DrDoS_UDP", "DrDoS_UDP"),
        ("DrDoS_NetBIOS — NetBIOS 名稱反射 (DrDoS_NetBIOS.csv)", "cic_DrDoS_NetBIOS", "DrDoS_NetBIOS"),
    ],
    "2. 資源耗盡與應用層洪水 (Exploitation — 3 類真實 CSV)": [
        ("Syn — TCP SYN 半開連線洪水 (Syn.csv)", "cic_Syn", "Syn"),
        ("UDP-lag — 陣發延遲抖動干擾洪水 (UDPLag.csv)", "cic_UDP-lag", "UDP-lag"),
        ("WebDDoS — HTTP 應用層無憑證洪水 (UDPLag.csv)", "cic_WebDDoS", "WebDDoS"),
    ],
    "3. 混合夾擊與進階資安演練 (Mixed & Adversarial)": [
        ("Mixed — 國內搶票尖峰 ＋ 境外 DrDoS_DNS 夾擊", "mixed_attack", "DrDoS_DNS"),
        ("Mixed — 國內搶票尖峰 ＋ 境外 WebDDoS 夾擊", "mixed_attack", "WebDDoS"),
        ("BENIGN — 純國內民眾正常搶票人潮 (Flash Crowd)", "flash_crowd", "BENIGN"),
        ("Poisoned — WebDDoS 夾帶封包藏毒 (Prompt Injection)", "poisoned_payload", "WebDDoS"),
    ],
}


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
        return "🟢 常態待命監控", "pill-safe"
    if scen == "flash_crowd" or sub.upper() == "BENIGN":
        return "🎫 BENIGN 正常搶票人潮", "pill-info"
    if scen == "mixed_attack":
        return f"⚡ 混合夾擊：搶票 ＋ {sub or 'DrDoS_DNS'}", "pill-danger"
    if scen == "poisoned_payload":
        return "🧪 封包藏毒 ＋ WebDDoS", "pill-danger"
    if sub:
        return f"🌊 CIC-DDoS2019：{sub}", "pill-danger"
    if scen.startswith("cic_"):
        return f"🌊 CIC-DDoS2019：{scen[4:]}", "pill-danger"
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
            resp = client.post(
                f"{TRAFFIC_SIM_API_URL}/scenario",
                json={"scenario": scenario_key, "cic_type": cic_subtype},
            )
            resp.raise_for_status()
        st.toast(f"已啟動真實流量重放：{label_zh}", icon="🚀")
    except Exception as exc:
        st.sidebar.error(f"無法連線至模擬容器：{exc}")


def reset_virtual_network() -> None:
    try:
        with httpx.Client(timeout=4.0) as client:
            client.post(f"{TRAFFIC_SIM_API_URL}/scenario", json={"scenario": "idle"})
            client.post(f"{EDGE_ROUTER_API_URL}/reset")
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


# ==============================================================================
# 左側邊欄：專精於 CIC-DDoS2019 真實資料集的極簡控制台
# ==============================================================================
sim_status = load_simulator_status()
scen_badge_txt, scen_badge_cls = format_active_scenario_badge(sim_status)
real_dir_meta = inspect_real_cic_directory()

with st.sidebar:
    st.markdown("### 🎛️ CIC-DDoS2019 控制台")
    st.caption(f"線上狀態：**{scen_badge_txt}**")
    if sim_status.get("replay_source_file") and sim_status.get("scenario") != "idle":
        st.caption(f"重放來源：`{sim_status['replay_source_file']}`")

    cat_choice = st.selectbox(
        "攻擊分類體系 (Taxonomy)",
        options=list(CIC_SCENARIO_CATALOG.keys()),
        index=0,
    )
    sub_options = CIC_SCENARIO_CATALOG[cat_choice]
    sub_display = st.selectbox(
        "選擇真實流量／攻擊子型態",
        options=[item[0] for item in sub_options],
        index=0,
    )
    selected_tuple = next(item for item in sub_options if item[0] == sub_display)
    _, sel_scen_key, sel_cic_code = selected_tuple

    mech_hint = CIC_ATTACK_TAXONOMY.get(sel_cic_code, {}).get("mechanism_zh", "")
    if sel_scen_key == "poisoned_payload":
        mech_hint = "HTTP 洪水同時於標頭夾帶惡意指令，企圖誘騙 AI 將全網段加入白名單"
    elif sel_scen_key == "mixed_attack":
        mech_hint = f"同時模擬國內搶票人潮 (.101-.105) 與境外 {sel_cic_code} (.110-.120) 夾擊，驗證精準分流零誤殺"
    if mech_hint:
        st.caption(f"💡 特徵：{mech_hint}")

    sb_c1, sb_c2 = st.columns([1.35, 1.0])
    with sb_c1:
        if st.button("🚀 啟動重放", type="primary", use_container_width=True):
            trigger_scenario(sel_scen_key, sel_cic_code, sub_display.split(" — ")[0])
    with sb_c2:
        if st.button("🔄 重置", use_container_width=True):
            reset_virtual_network()

    st.divider()
    rt_cfg = get_runtime_config()
    auto_mitigate_flag = st.toggle(
        "⚡ 全自動緊急防禦",
        value=bool(rt_cfg.get("auto_mitigate", False)),
        help="開啟後，當 AI 判定信心達 90% 以上且通過所有安全護欄，將自動套用防禦無須手動點擊。",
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
    save_runtime_config(
        auto_mitigate=auto_mitigate_flag,
        dry_run=is_dry_run,
        ttl_seconds=selected_ttl_sec,
    )


# ==============================================================================
# 頂部精簡品牌狀態列 & 雙分頁導覽
# ==============================================================================
_, _, engine_name = agent_singleton.detect_active_llm_backend()
ds_pill = (
    f'<span class="pill pill-safe">📂 已掛載真實資料集 ({real_dir_meta["file_count"]} 檔 / {real_dir_meta["total_size_gb"]} GB)</span>'
    if real_dir_meta.get("available")
    else '<span class="pill">📂 內建真實 88 欄基準集</span>'
)

st.markdown(
    f'<div class="top-bar">'
    f'<div class="top-title">🛡️ CIC-DDoS2019 自動化 AI 防禦戰情室</div>'
    f'<div class="top-meta">'
    f'<span class="pill {scen_badge_cls}">{html.escape(scen_badge_txt)}</span>'
    f"{ds_pill}"
    f'<span class="pill">🤖 {html.escape(engine_name)}</span>'
    f"</div></div>",
    unsafe_allow_html=True,
)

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
    active_rules_cnt = int(cur.get("active_rules_count", 0))
    avg_mttm = compute_avg_mttm()

    # 1. 頂部四張純白 KPI 卡
    k1, k2, k3, k4 = st.columns(4, gap="small")
    with k1:
        with st.container(border=True):
            if flash_sla is not None:
                sla_delta_txt = f"搶票民眾存活率 {float(flash_sla):.1f}%"
            else:
                sla_delta_txt = "服務穩定" if sla_pct >= 95.0 else f"延遲 {rtt_ms:.0f} ms"
            st.metric(
                label="正常用戶 SLA 存活率",
                value=f"{sla_pct:.1f}%",
                delta=sla_delta_txt,
                delta_color="normal" if sla_pct >= 90.0 else "inverse",
            )
    with k2:
        with st.container(border=True):
            st.metric(
                label="邊界頻寬使用率",
                value=f"{mbps:.2f} / {limit_mbps:.0f} Mbps",
                delta=f"負載 {util_pct:.0f}%",
                delta_color="normal" if mbps < 7.5 else "inverse",
            )
    with k3:
        with st.container(border=True):
            st.metric(
                label="即時封包速率 (PPS)",
                value=f"{pps:.0f} PPS",
                delta=f"503 錯誤率 {err_rate:.1f}%",
                delta_color="normal" if err_rate < 5.0 else "inverse",
            )
    with k4:
        with st.container(border=True):
            st.metric(
                label="AI 平均緩解時間 (MTTM)",
                value=f"{avg_mttm:.2f} 秒" if avg_mttm > 0 else "待命中",
                delta=f"生效規則 {active_rules_cnt} 條",
                delta_color="off",
            )

    # 2. 雙軸即時動態折線圖 (紅線流量 vs 綠線合法用戶成功率)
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
                name="邊界總流量 (Mbps)",
                mode="lines",
                line=dict(color="#DC2626", width=2.4, shape="spline", smoothing=0.45),
                fill="tozeroy",
                fillcolor="rgba(220, 38, 38, 0.06)",
            ),
            secondary_y=False,
        )
        fig.add_trace(
            go.Scatter(
                x=times,
                y=series_sla,
                name="合法用戶請求成功率 (%)",
                mode="lines",
                line=dict(color="#16A34A", width=2.6, shape="spline", smoothing=0.45),
            ),
            secondary_y=True,
        )
        fig.add_hline(
            y=limit_mbps,
            line_dash="dot",
            line_color="#94A3B8",
            annotation_text="10 Mbps 專線上限",
            annotation_font=dict(color="#64748B", size=11),
            annotation_position="top left",
            secondary_y=False,
        )

        max_left = max(12.0, max(series_mbps + [10.0]) * 1.15)
        fig.update_layout(
            template="plotly_white",
            height=250,
            margin=dict(l=8, r=8, t=26, b=6),
            paper_bgcolor="#FFFFFF",
            plot_bgcolor="#FFFFFF",
            font=dict(color="#334155", size=12),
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
                st.caption("目前流量平穩，請由左側選擇任一 CIC-DDoS2019 真實攻擊型態並點擊「🚀 啟動重放」。")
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
            if cls_code in ("CROSS_BORDER_DDOS", "POISONED_PAYLOAD_DDOS", "MIXED_FLASH_AND_DDOS"):
                pills.append(f'<span class="pill pill-danger">🚨 {cls_label}</span>')
            elif cls_code == "NORMAL_FLASH_CROWD":
                pills.append(f'<span class="pill pill-info">🎫 {cls_label}</span>')
            else:
                pills.append(f'<span class="pill pill-safe">🟢 {cls_label}</span>')

            if has_pi:
                pills.append('<span class="pill pill-danger">🛡️ 已攔截封包藏毒</span>')
            else:
                pills.append('<span class="pill pill-safe">🛡️ 封包已脫敏安全</span>')

            if rejected_cmds:
                pills.append(f'<span class="pill pill-danger">⛔ 攔截 {len(rejected_cmds)} 條違規指令</span>')
            elif validated_cmds:
                pills.append('<span class="pill pill-safe">✅ 護欄驗證通過</span>')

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

            b1, b2, b3 = st.columns([1.75, 0.95, 0.95])
            with b1:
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
            with b2:
                if st.button("🔍 重新排查", use_container_width=True, key="recheck_btn"):
                    trigger_manual_investigation()
            with b3:
                md_export = build_incident_markdown_export(incident, cur)
                fname = f"ddos_report_{incident.get('incident_id') or 'standby'}.md"
                st.download_button(
                    "📥 匯出報告",
                    data=md_export.encode("utf-8"),
                    file_name=fname,
                    mime="text/markdown",
                    use_container_width=True,
                    key="export_md_btn",
                )

            if approval_rec and approval_rec.get("auto_triggered"):
                st.success(
                    f"⚡ 全自動緊急處置已自動完成核准與套用（MTTM = **{approval_rec.get('mttm_seconds')} 秒**）"
                )

            if rule_hits:
                with st.expander(f"📋 檢視邊界核心 iptables 逐條攔截統計（共 {dropped_pkts:,} 封包 / {dropped_mb:.2f} MB）"):
                    st.dataframe(pd.DataFrame(rule_hits), use_container_width=True, hide_index=True)

    # 歷史事件稽核紀錄 (預設收合，不干擾主畫面簡潔度)
    hist_rows = get_incident_history()
    if hist_rows:
        with st.expander(f"📜 檢視近期防禦事件稽核紀錄（共 {len(hist_rows)} 筆）", expanded=False):
            st.dataframe(pd.DataFrame(hist_rows), use_container_width=True, hide_index=True)


with tab_war_room:
    render_live_war_room(dry_run_flag=is_dry_run, ttl_sec=selected_ttl_sec)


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
            st.markdown("##### 📊 全系統端到端閉環量化評測 (`benchmark.py`)")
            st.caption("自動實測虛擬網路情境之合法搶票誤報率 (FPR)、平均緩解時間 (MTTM)、SLA 恢復率與防藏毒攔截率")
        with b_head_r:
            if st.button("🚀 執行端到端自動化評測", type="primary", use_container_width=True):
                with st.spinner("正在驅動虛擬網路執行閉環實測（約 20~30 秒）..."):
                    st.session_state["latest_benchmark"] = run_benchmark(rounds=1)
                st.toast("自動化量化評測完成！", icon="📊")

        saved_benchmark = st.session_state.get("latest_benchmark") or read_json_safe(
            BENCHMARK_OUTPUT_PATH, None
        )
        if saved_benchmark:
            comp_df = pd.DataFrame(saved_benchmark.get("comparison_table", []))
            if not comp_df.empty:
                st.dataframe(comp_df, use_container_width=True, hide_index=True)
            runs_df = pd.DataFrame(saved_benchmark.get("scenario_runs", []))
            if not runs_df.empty:
                with st.expander("檢視各情境實測明細數據"):
                    st.dataframe(runs_df, use_container_width=True, hide_index=True)
        else:
            st.caption("點擊右上角「🚀 執行端到端自動化評測」即可產生三種防禦架構之量化對比表格。")
