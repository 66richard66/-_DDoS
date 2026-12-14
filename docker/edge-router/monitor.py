import asyncio
import json
import math
import os
import re
import shlex
import subprocess
import threading
import time
import uuid
from collections import Counter, deque
from contextlib import asynccontextmanager
from typing import Any, Deque, Dict, List, Optional

import httpx
import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel

ROUTER_IP = os.getenv("ROUTER_IP", "172.28.0.10")
WEB_SERVER_IP = os.getenv("WEB_SERVER_IP", "172.28.0.20")
BRAIN_IP = os.getenv("BRAIN_IP", "172.28.0.30")
BRAIN_ALERT_WEBHOOK_URL = os.getenv("BRAIN_ALERT_WEBHOOK_URL", "http://172.28.0.30:9002/alert")
LINK_BANDWIDTH_MBIT = float(os.getenv("LINK_BANDWIDTH_MBIT", "10"))

ALERT_MBPS_THRESHOLD = float(os.getenv("ALERT_MBPS_THRESHOLD", "3.5"))
ALERT_PPS_THRESHOLD = float(os.getenv("ALERT_PPS_THRESHOLD", "180"))
ALERT_ERROR_RATE_THRESHOLD = float(os.getenv("ALERT_ERROR_RATE_THRESHOLD", "0.15"))
ALERT_COOLDOWN_SECONDS = float(os.getenv("ALERT_COOLDOWN_SECONDS", "30"))
SHARED_STATE_DIR = os.getenv("SHARED_STATE_DIR", "/shared_state")

IPTABLES_BIN = "iptables"

# 即時封包抽樣緩衝區與來源連線滑動視窗
tshark_samples: Deque[Dict[str, Any]] = deque(maxlen=500)
tshark_ip_timestamps: Deque[tuple[float, str, int]] = deque(maxlen=6000)
state_lock = threading.Lock()

# 已套用的防禦規則紀錄
applied_rules: Dict[str, Dict[str, Any]] = {}

# 遙測時間序列 (保留最近 120 秒)
telemetry_history: Deque[Dict[str, Any]] = deque(maxlen=120)
latest_telemetry: Dict[str, Any] = {
    "timestamp": time.time(),
    "pps": 0.0,
    "bps": 0.0,
    "mbps": 0.0,
    "bandwidth_limit_mbps": LINK_BANDWIDTH_MBIT,
    "bandwidth_utilization_pct": 0.0,
    "http_error_rate": 0.0,
    "legit_sla_pct": 100.0,
    "legit_rtt_ms": 30.0,
    "active_rules_count": 0,
    "cooldown_remaining_sec": 0.0,
    "alert_triggered": False,
}

last_alert_timestamp: float = 0.0
consecutive_breach_count: int = 0


def detect_iptables_binary() -> str:
    """自動偵測當前 Linux 核心支援的 iptables 執行檔 (nft 或 legacy)。"""
    for candidate in ("iptables", "iptables-nft", "iptables-legacy"):
        res = subprocess.run([candidate, "-L", "-n"], capture_output=True, text=True)
        if res.returncode == 0:
            return candidate
    return "iptables"


def run_cmd(args: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, check=False)


def setup_router_dataplane() -> None:
    """初始化邊界路由器的核心轉發、10 Mbps tc 頻寬限制與 iptables 計數/防禦子鏈。"""
    global IPTABLES_BIN
    IPTABLES_BIN = detect_iptables_binary()

    # 確保開啟 IPv4 轉發並關閉同網段 ICMP Redirect，讓所有封包強制流經邊界路由器
    for sysctl_key, val in [
        ("net.ipv4.ip_forward", "1"),
        ("net.ipv4.conf.all.send_redirects", "0"),
        ("net.ipv4.conf.default.send_redirects", "0"),
        ("net.ipv4.conf.eth0.send_redirects", "0"),
    ]:
        run_cmd(["sysctl", "-w", f"{sysctl_key}={val}"])

    setup_tc_shaping()
    setup_iptables_chains()


def setup_tc_shaping() -> None:
    """使用 Linux tc (HTB + TBF) 將業務轉發線路頻寬限制為 10 Mbps，並保留管理控制通道順暢。"""
    run_cmd(["tc", "qdisc", "del", "dev", "eth0", "root"])
    run_cmd(["tc", "qdisc", "add", "dev", "eth0", "root", "handle", "1:", "htb", "default", "20"])
    # Class 1:10 管理控制通道 (與 AI Brain 172.28.0.30 及 Gateway 通訊不受資料平面塞爆影響)
    run_cmd([
        "tc", "class", "add", "dev", "eth0", "parent", "1:", "classid", "1:10",
        "htb", "rate", "100mbit", "ceil", "100mbit"
    ])
    # Class 1:20 關鍵業務專線通道：嚴格限制為 10 Mbps 並掛載 TBF 佇列重現頻寬飽和效應
    limit_str = f"{int(LINK_BANDWIDTH_MBIT)}mbit"
    run_cmd([
        "tc", "class", "add", "dev", "eth0", "parent", "1:", "classid", "1:20",
        "htb", "rate", limit_str, "ceil", limit_str
    ])
    run_cmd([
        "tc", "qdisc", "add", "dev", "eth0", "parent", "1:20", "handle", "20:",
        "tbf", "rate", limit_str, "burst", "32kbit", "latency", "360ms"
    ])
    # Class 1:30 預留給 AI Agent 動態下發 tc filter 進行細緻限流 (預設 4mbit)
    run_cmd([
        "tc", "class", "add", "dev", "eth0", "parent", "1:", "classid", "1:30",
        "htb", "rate", "4mbit", "ceil", "5mbit"
    ])

    for mgmt_ip in (BRAIN_IP, "172.28.0.1"):
        run_cmd([
            "tc", "filter", "add", "dev", "eth0", "protocol", "ip", "parent", "1:0",
            "prio", "1", "u32", "match", "ip", "dst", f"{mgmt_ip}/32", "flowid", "1:10"
        ])
        run_cmd([
            "tc", "filter", "add", "dev", "eth0", "protocol", "ip", "parent", "1:0",
            "prio", "1", "u32", "match", "ip", "src", f"{mgmt_ip}/32", "flowid", "1:10"
        ])


def setup_iptables_chains() -> None:
    """建立 AIOPS_TELEMETRY (流量計數) 與 AIOPS_MITIGATION (動態防禦) 子鏈。"""
    run_cmd([IPTABLES_BIN, "-P", "FORWARD", "ACCEPT"])

    for chain in ("AIOPS_MITIGATION", "AIOPS_TELEMETRY"):
        run_cmd([IPTABLES_BIN, "-N", chain])
        run_cmd([IPTABLES_BIN, "-F", chain])

    # 確保子鏈掛載於 FORWARD 最前端 (先計數進入邊界的總請求流量，或先過防禦鏈再計轉發流量)
    # 設計：AIOPS_MITIGATION 在最前，被 DROP 的惡意封包不會進入後續轉發與 10Mbps TBF 出口佇列！
    # AIOPS_TELEMETRY_RAW 統計抵達邊界的原始流量，AIOPS_TELEMETRY 統計通過防禦後的淨轉發流量
    run_cmd([IPTABLES_BIN, "-N", "AIOPS_RAW_IN"])
    run_cmd([IPTABLES_BIN, "-F", "AIOPS_RAW_IN"])

    for chain in ("AIOPS_TELEMETRY", "AIOPS_MITIGATION", "AIOPS_RAW_IN"):
        while run_cmd([IPTABLES_BIN, "-D", "FORWARD", "-j", chain]).returncode == 0:
            pass

    # 掛載順序：1. AIOPS_RAW_IN -> 2. AIOPS_MITIGATION -> 3. AIOPS_TELEMETRY
    run_cmd([IPTABLES_BIN, "-I", "FORWARD", "1", "-j", "AIOPS_TELEMETRY"])
    run_cmd([IPTABLES_BIN, "-I", "FORWARD", "1", "-j", "AIOPS_MITIGATION"])
    run_cmd([IPTABLES_BIN, "-I", "FORWARD", "1", "-j", "AIOPS_RAW_IN"])

    # 在 AIOPS_RAW_IN 與 AIOPS_TELEMETRY 分別記錄雙向業務封包並啟用 conntrack 狀態追蹤
    for chain in ("AIOPS_RAW_IN", "AIOPS_TELEMETRY"):
        run_cmd([
            IPTABLES_BIN, "-A", chain, "-d", f"{WEB_SERVER_IP}/32",
            "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED", "-j", "RETURN"
        ])
        run_cmd([IPTABLES_BIN, "-A", chain, "-d", f"{WEB_SERVER_IP}/32", "-j", "RETURN"])
        run_cmd([IPTABLES_BIN, "-A", chain, "-s", f"{WEB_SERVER_IP}/32", "-j", "RETURN"])


def read_chain_counters(chain_name: str) -> tuple[int, int]:
    """讀取指定 iptables 子鏈累積的封包數 (packets) 與位元組數 (bytes)。"""
    res = run_cmd([IPTABLES_BIN, "-L", chain_name, "-v", "-n", "-x"])
    if res.returncode != 0:
        return 0, 0
    total_pkts = 0
    total_bytes = 0
    for line in res.stdout.splitlines()[2:]:
        parts = line.split()
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            total_pkts += int(parts[0])
            total_bytes += int(parts[1])
    return total_pkts, total_bytes


def read_mitigation_rule_hits() -> Dict[str, Any]:
    """即時讀取 Linux 核心 AIOPS_MITIGATION 子鏈每條防禦規則的真實封包丟棄計數與阻斷流量 (MB)。"""
    res = run_cmd([IPTABLES_BIN, "-L", "AIOPS_MITIGATION", "-v", "-n", "-x"])
    if res.returncode != 0:
        return {"dropped_packets": 0, "dropped_bytes": 0, "dropped_mb": 0.0, "rules": []}

    total_pkts = 0
    total_bytes = 0
    rules_detail: List[Dict[str, Any]] = []
    for line in res.stdout.splitlines()[2:]:
        parts = line.split()
        if len(parts) >= 9 and parts[0].isdigit() and parts[1].isdigit():
            pkts = int(parts[0])
            nbytes = int(parts[1])
            target = parts[2]
            proto = parts[3]
            src_cidr = parts[7]
            extra = " ".join(parts[9:]) if len(parts) > 9 else ""
            if target == "DROP":
                total_pkts += pkts
                total_bytes += nbytes
                rules_detail.append(
                    {
                        "source": src_cidr,
                        "proto": proto,
                        "target": target,
                        "dropped_packets": pkts,
                        "dropped_mb": round(nbytes / (1024 * 1024), 2),
                        "detail": extra[:80],
                    }
                )
    return {
        "dropped_packets": total_pkts,
        "dropped_bytes": total_bytes,
        "dropped_mb": round(total_bytes / (1024 * 1024), 2),
        "rules": rules_detail,
    }


def tshark_capture_worker() -> None:
    """背景執行 tshark 擷取流經邊界路由器的 HTTP 請求封包欄位，供封包特徵過濾器與來源統計使用。"""
    cmd = [
        "tshark", "-i", "eth0", "-l", "-n",
        "-f", f"tcp dst port 8000 and dst host {WEB_SERVER_IP}",
        "-Y", "http.request",
        "-T", "fields",
        "-E", "separator=\t",
        "-e", "ip.src",
        "-e", "http.request.method",
        "-e", "http.request.full_uri",
        "-e", "http.user_agent",
        "-e", "http.cookie",
        "-e", "frame.len",
        "-e", "http.referer",
    ]
    while True:
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1
            )
            if proc.stdout is None:
                time.sleep(3.0)
                continue
            for line in proc.stdout:
                now = time.time()
                fields = line.rstrip("\n").split("\t")
                if len(fields) < 6:
                    continue
                src_ip = fields[0].strip()
                if not src_ip:
                    continue
                method = fields[1].strip() or "GET"
                uri = fields[2].strip()
                ua = fields[3].strip()
                cookie = fields[4].strip()
                frame_len = int(fields[5].strip()) if fields[5].strip().isdigit() else 200
                referer = fields[6].strip() if len(fields) > 6 else ""

                with state_lock:
                    tshark_ip_timestamps.append((now, src_ip, frame_len))
                    tshark_samples.append(
                        {
                            "timestamp": now,
                            "src_ip": src_ip,
                            "method": method,
                            "uri": uri[:600],
                            "user_agent": ua[:300],
                            "has_cookie": "tw_ticket_session=" in cookie,
                            "payload_length": frame_len,
                            "extra_headers": f"referer:{referer[:250]} | cookie_len:{len(cookie)}",
                        }
                    )
            proc.wait()
        except Exception:
            pass
        time.sleep(2.0)


def read_json_file(path: str, default: Any) -> Any:
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return default


def write_json_atomic(path: str, data: Any) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


def check_expired_ttl_rules() -> None:
    """在邊界路由器端同步檢查到期之 TTL 規則並自動移除。"""
    now = time.time()
    expired_ids = [
        rid for rid, info in list(applied_rules.items())
        if info.get("expires_at", now + 1) <= now
    ]
    for rid in expired_ids:
        remove_mitigation_rule_by_id(rid, reason="TTL_EXPIRED_AUTO_RECOVERY")


def normalize_iptables_command(raw_cmd: str) -> List[str]:
    """將驗證通過的 iptables / tc 指令轉為標準引數陣列，並將 FORWARD 防禦規則統一導向 AIOPS_MITIGATION 子鏈。"""
    tokens = shlex.split(raw_cmd.strip())
    if not tokens:
        return []
    if tokens[0] == "iptables":
        tokens[0] = IPTABLES_BIN
        for i, tok in enumerate(tokens):
            if tok in ("-A", "-I", "-D") and i + 1 < len(tokens) and tokens[i + 1] == "FORWARD":
                tokens[i + 1] = "AIOPS_MITIGATION"
    return tokens


def build_delete_tokens(apply_tokens: List[str]) -> Optional[List[str]]:
    if not apply_tokens:
        return None
    if apply_tokens[0].endswith("iptables") or "iptables" in apply_tokens[0]:
        del_tokens = list(apply_tokens)
        for i, tok in enumerate(del_tokens):
            if tok in ("-A", "-I"):
                del_tokens[i] = "-D"
                # 若為 -I CHAIN 1 ... 需移除規則編號
                if i + 2 < len(del_tokens) and del_tokens[i + 2].isdigit():
                    del_tokens.pop(i + 2)
                return del_tokens
    return None


def remove_mitigation_rule_by_id(rule_id: str, reason: str = "MANUAL") -> bool:
    info = applied_rules.pop(rule_id, None)
    if not info:
        return False
    del_tokens = info.get("delete_tokens")
    if del_tokens:
        run_cmd(del_tokens)
    elif info.get("command", "").strip().startswith("tc "):
        setup_tc_shaping()
    return True


async def telemetry_monitor_loop() -> None:
    """第一層輕量級監控迴圈：每秒採樣 PPS、BPS、HTTP 錯誤率與合法用戶 SLA，超標時依 30 秒冷卻機制通知 AI Agent。"""
    global latest_telemetry, last_alert_timestamp, consecutive_breach_count

    os.makedirs(SHARED_STATE_DIR, exist_ok=True)
    prev_fwd_pkts, prev_fwd_bytes = read_chain_counters("AIOPS_TELEMETRY")
    prev_raw_pkts, prev_raw_bytes = read_chain_counters("AIOPS_RAW_IN")
    prev_ts = time.time()

    async with httpx.AsyncClient(timeout=2.5) as client:
        while True:
            await asyncio.sleep(1.0)
            now = time.time()
            dt = max(0.2, now - prev_ts)

            check_expired_ttl_rules()

            cur_fwd_pkts, cur_fwd_bytes = read_chain_counters("AIOPS_TELEMETRY")
            cur_raw_pkts, cur_raw_bytes = read_chain_counters("AIOPS_RAW_IN")

            fwd_dpkts = max(0, cur_fwd_pkts - prev_fwd_pkts)
            fwd_dbytes = max(0, cur_fwd_bytes - prev_fwd_bytes)
            raw_dpkts = max(0, cur_raw_pkts - prev_raw_pkts)
            raw_dbytes = max(0, cur_raw_bytes - prev_raw_bytes)

            prev_fwd_pkts, prev_fwd_bytes = cur_fwd_pkts, cur_fwd_bytes
            prev_raw_pkts, prev_raw_bytes = cur_raw_pkts, cur_raw_bytes
            prev_ts = now

            # 轉發後之實際線路佔用流量 (決定 10 Mbps 專線是否塞爆與 SLA 是否回升)
            pps = round(fwd_dpkts / dt, 1)
            bps = round((fwd_dbytes * 8.0) / dt, 1)
            mbps = round(bps / 1_000_000.0, 3)

            # 抵達邊界路由器的原始總流量 (可對比被 AIOPS_MITIGATION 攔截掉的攻擊流量)
            ingress_pps = round(raw_dpkts / dt, 1)
            ingress_mbps = round(((raw_dbytes * 8.0) / dt) / 1_000_000.0, 3)
            dropped_mbps = round(max(0.0, ingress_mbps - mbps), 3)

            ws_metrics = read_json_file(
                os.path.join(SHARED_STATE_DIR, "webserver_metrics.json"), {}
            )
            legit_sla = read_json_file(
                os.path.join(SHARED_STATE_DIR, "legit_sla.json"), {}
            )
            sim_status = read_json_file(
                os.path.join(SHARED_STATE_DIR, "simulator_status.json"), {}
            )

            http_error_rate = float(ws_metrics.get("http_error_rate", 0.0))
            sla_pct = float(legit_sla.get("sla_pct", 100.0))
            rtt_ms = float(legit_sla.get("avg_rtt_ms", 26.0))
            domestic_flash_sla = sim_status.get("domestic_flash_sla_pct")

            util_pct = round(min(150.0, (mbps / max(0.1, LINK_BANDWIDTH_MBIT)) * 100.0), 1)
            cooldown_rem = max(0.0, ALERT_COOLDOWN_SECONDS - (now - last_alert_timestamp))

            is_breached = (
                mbps >= ALERT_MBPS_THRESHOLD
                or pps >= ALERT_PPS_THRESHOLD
                or http_error_rate >= ALERT_ERROR_RATE_THRESHOLD
                or sla_pct < 80.0
            )

            if is_breached:
                consecutive_breach_count += 1
            else:
                consecutive_breach_count = 0

            triggered_now = False
            if consecutive_breach_count >= 2 and cooldown_rem <= 0.0:
                last_alert_timestamp = now
                cooldown_rem = ALERT_COOLDOWN_SECONDS
                triggered_now = True
                alert_payload = {
                    "alert_id": f"ALT-{int(now)}-{uuid.uuid4().hex[:6]}",
                    "timestamp": now,
                    "mbps": mbps,
                    "ingress_mbps": ingress_mbps,
                    "pps": pps,
                    "http_error_rate": http_error_rate,
                    "legit_sla_pct": sla_pct,
                    "reason": (
                        f"邊界流量或服務異常超標 (頻寬={mbps:.2f} Mbps, "
                        f"封包率={pps:.0f} PPS, 錯誤率={http_error_rate*100:.1f}%, "
                        f"合法用戶 SLA={sla_pct:.1f}%)"
                    ),
                }
                write_json_atomic(
                    os.path.join(SHARED_STATE_DIR, "latest_alert.json"), alert_payload
                )
                asyncio.create_task(notify_brain_webhook(client, alert_payload))

            active_rules_snapshot = [
                {
                    "rule_id": rid,
                    "command": rinfo["command"],
                    "applied_at": rinfo["applied_at"],
                    "expires_at": rinfo["expires_at"],
                    "remaining_sec": round(max(0.0, rinfo["expires_at"] - now), 1),
                }
                for rid, rinfo in list(applied_rules.items())
            ]

            mitigation_hits = read_mitigation_rule_hits()

            point = {
                "timestamp": now,
                "time_str": time.strftime("%H:%M:%S", time.localtime(now)),
                "pps": pps,
                "ingress_pps": ingress_pps,
                "bps": bps,
                "mbps": mbps,
                "ingress_mbps": ingress_mbps,
                "dropped_mbps": dropped_mbps,
                "bandwidth_limit_mbps": LINK_BANDWIDTH_MBIT,
                "bandwidth_utilization_pct": util_pct,
                "http_error_rate": http_error_rate,
                "legit_sla_pct": sla_pct,
                "legit_rtt_ms": rtt_ms,
                "domestic_flash_sla_pct": domestic_flash_sla,
                "active_rules_count": len(active_rules_snapshot),
                "active_rules": active_rules_snapshot,
                "mitigation_dropped_packets": mitigation_hits["dropped_packets"],
                "mitigation_dropped_mb": mitigation_hits["dropped_mb"],
                "mitigation_rule_hits": mitigation_hits["rules"],
                "cooldown_remaining_sec": round(cooldown_rem, 1),
                "alert_triggered": triggered_now,
            }

            latest_telemetry = point
            telemetry_history.append(point)

            write_json_atomic(
                os.path.join(SHARED_STATE_DIR, "telemetry.json"),
                {
                    "current": latest_telemetry,
                    "history": list(telemetry_history),
                },
            )


async def notify_brain_webhook(client: httpx.AsyncClient, payload: Dict[str, Any]) -> None:
    try:
        await client.post(BRAIN_ALERT_WEBHOOK_URL, json=payload)
    except Exception:
        pass


def parse_conntrack_and_flows() -> Dict[str, Any]:
    """結合 Linux conntrack 連線追蹤表與最近 6 秒封包觀測視窗，計算各來源 IP 流量佔比與香農熵 (Shannon Entropy)。"""
    ip_counts: Counter[str] = Counter()
    ip_bytes: Counter[str] = Counter()
    conntrack_entries = 0

    # 1. 讀取核心 conntrack 追蹤紀錄
    res = run_cmd(["conntrack", "-L"])
    src_pattern = re.compile(r"src=(\d+\.\d+\.\d+\.\d+)\s+dst=" + re.escape(WEB_SERVER_IP))
    if res.returncode == 0 and res.stdout:
        for line in res.stdout.splitlines():
            m = src_pattern.search(line)
            if m:
                src_ip = m.group(1)
                if src_ip != ROUTER_IP:
                    ip_counts[src_ip] += 1
                    conntrack_entries += 1

    # 2. 結合 tshark 近期滑動視窗 (6 秒) 封包計數，確保短連線或 stateless 洪水亦能精確追蹤
    now = time.time()
    window_sec = 6.0
    with state_lock:
        recent_pkts = [item for item in tshark_ip_timestamps if now - item[0] <= window_sec]

    for _, src_ip, flen in recent_pkts:
        if src_ip not in (ROUTER_IP, WEB_SERVER_IP, BRAIN_IP):
            ip_counts[src_ip] += 1
            ip_bytes[src_ip] += flen

    # 3. 若 tshark 尚未捕捉到 (如極簡核心環境)，合併 webserver_samples 近期來源作為保底
    if not ip_counts:
        ws_samples = read_json_file(
            os.path.join(SHARED_STATE_DIR, "webserver_samples.json"), []
        )
        for s in ws_samples:
            if now - float(s.get("timestamp", 0)) <= 8.0:
                sip = s.get("src_ip", "")
                if sip and sip not in (ROUTER_IP, WEB_SERVER_IP, BRAIN_IP):
                    ip_counts[sip] += 1
                    ip_bytes[sip] += int(s.get("payload_length", 300))

    total_count = sum(ip_counts.values())
    entropy = 0.0
    if total_count > 0:
        for cnt in ip_counts.values():
            p = cnt / total_count
            if p > 0:
                entropy -= p * math.log2(p)

    top_sources = []
    for ip, cnt in ip_counts.most_common(15):
        est_mbps = round(((ip_bytes[ip] * 8.0) / window_sec) / 1_000_000.0, 3)
        top_sources.append(
            {
                "ip": ip,
                "connection_or_packet_count": cnt,
                "share_pct": round((cnt / max(1, total_count)) * 100.0, 2),
                "estimated_mbps": est_mbps,
            }
        )

    return {
        "timestamp": now,
        "conntrack_table_entries": conntrack_entries,
        "total_observed_events": total_count,
        "unique_source_ips": len(ip_counts),
        "source_ip_shannon_entropy": round(entropy, 4),
        "current_bandwidth_mbps": latest_telemetry.get("mbps", 0.0),
        "ingress_bandwidth_mbps": latest_telemetry.get("ingress_mbps", 0.0),
        "bandwidth_utilization_pct": latest_telemetry.get("bandwidth_utilization_pct", 0.0),
        "http_error_rate": latest_telemetry.get("http_error_rate", 0.0),
        "legit_sla_pct": latest_telemetry.get("legit_sla_pct", 100.0),
        "top_sources": top_sources,
    }


class MitigateRequest(BaseModel):
    commands: List[str]
    dry_run: bool = False
    ttl_seconds: int = 900


class RemoveRuleRequest(BaseModel):
    rule_id: str


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_router_dataplane()
    capture_thread = threading.Thread(target=tshark_capture_worker, daemon=True)
    capture_thread.start()
    monitor_task = asyncio.create_task(telemetry_monitor_loop())
    yield
    monitor_task.cancel()


app = FastAPI(title="Edge Router Telemetry & Mitigation Controller", lifespan=lifespan)


@app.get("/telemetry")
async def get_telemetry() -> Dict[str, Any]:
    return {
        "current": latest_telemetry,
        "history": list(telemetry_history),
    }


@app.get("/conntrack_sources")
async def get_conntrack_sources() -> Dict[str, Any]:
    return parse_conntrack_and_flows()


@app.get("/packet_samples")
async def get_packet_samples() -> Dict[str, Any]:
    now = time.time()
    with state_lock:
        samples = [s for s in tshark_samples if now - float(s.get("timestamp", 0)) <= 12.0]

    # 合併應用層觀察到的近期樣本，確保標頭與查詢特徵抽樣完整
    ws_samples = read_json_file(
        os.path.join(SHARED_STATE_DIR, "webserver_samples.json"), []
    )
    recent_ws = [s for s in ws_samples if now - float(s.get("timestamp", 0)) <= 12.0]
    combined = (samples + recent_ws)[-250:]
    return {
        "timestamp": now,
        "sample_count": len(combined),
        "samples": combined,
    }


@app.post("/mitigate")
async def apply_mitigation(req: MitigateRequest) -> Dict[str, Any]:
    now = time.time()
    results = []
    for cmd in req.commands:
        tokens = normalize_iptables_command(cmd)
        if not tokens:
            continue
        if req.dry_run:
            results.append(
                {
                    "command": cmd,
                    "normalized": " ".join(tokens),
                    "status": "DRY_RUN_SIMULATED",
                    "returncode": 0,
                }
            )
            continue

        # 避免重複插入完全相同的 iptables 規則：先嘗試以 -C 檢查是否存在
        if "iptables" in tokens[0]:
            check_tokens = list(tokens)
            for i, tok in enumerate(check_tokens):
                if tok in ("-A", "-I"):
                    check_tokens[i] = "-C"
                    if i + 2 < len(check_tokens) and check_tokens[i + 2].isdigit():
                        check_tokens.pop(i + 2)
                    break
            exists_res = run_cmd(check_tokens)
            if exists_res.returncode == 0:
                results.append(
                    {
                        "command": cmd,
                        "normalized": " ".join(tokens),
                        "status": "ALREADY_ACTIVE",
                        "returncode": 0,
                    }
                )
                continue

        proc = run_cmd(tokens)
        rule_id = f"RULE-{uuid.uuid4().hex[:8]}"
        if proc.returncode == 0:
            applied_rules[rule_id] = {
                "rule_id": rule_id,
                "command": cmd,
                "normalized": " ".join(tokens),
                "delete_tokens": build_delete_tokens(tokens),
                "applied_at": now,
                "ttl_seconds": req.ttl_seconds,
                "expires_at": now + req.ttl_seconds,
            }
        results.append(
            {
                "rule_id": rule_id if proc.returncode == 0 else None,
                "command": cmd,
                "normalized": " ".join(tokens),
                "status": "APPLIED" if proc.returncode == 0 else "ERROR",
                "returncode": proc.returncode,
                "stderr": proc.stderr.strip(),
                "ttl_seconds": req.ttl_seconds,
                "expires_at": now + req.ttl_seconds if proc.returncode == 0 else None,
            }
        )

    return {
        "dry_run": req.dry_run,
        "ttl_seconds": req.ttl_seconds,
        "results": results,
        "active_rules_count": len(applied_rules),
    }


@app.post("/remove_rule")
async def remove_rule(req: RemoveRuleRequest) -> Dict[str, Any]:
    removed = remove_mitigation_rule_by_id(req.rule_id, reason="TTL_OR_API_REQUEST")
    return {"removed": removed, "rule_id": req.rule_id, "active_rules_count": len(applied_rules)}


@app.post("/reset")
async def reset_router_network() -> Dict[str, Any]:
    """一鍵重置邊界路由器防禦規則、流量控制佇列、抽樣緩衝區與告警冷卻計時。"""
    global last_alert_timestamp, consecutive_breach_count
    applied_rules.clear()
    run_cmd([IPTABLES_BIN, "-F", "AIOPS_MITIGATION"])
    setup_tc_shaping()
    last_alert_timestamp = 0.0
    consecutive_breach_count = 0
    with state_lock:
        tshark_samples.clear()
        tshark_ip_timestamps.clear()
    return {
        "ok": True,
        "message": "邊界路由器防火牆規則、10 Mbps TBF 佇列與告警冷卻狀態已重置",
    }


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=9000, log_level="warning")
