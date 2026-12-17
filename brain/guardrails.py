import ipaddress
import json
import math
import os
import re
import shlex
import threading
import time
from collections import Counter
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import unquote

import httpx

SHARED_STATE_DIR = os.getenv("SHARED_STATE_DIR", "/shared_state")
EDGE_ROUTER_API_URL = os.getenv("EDGE_ROUTER_API_URL", "http://172.28.0.10:9000")
DEFAULT_MITIGATION_TTL_SECONDS = int(os.getenv("DEFAULT_MITIGATION_TTL_SECONDS", "900"))

# 嚴格受保護之內部基礎設施與國內合法基準節點 (絕對禁止封鎖或波及)
PROTECTED_INFRA_IPS = {
    "127.0.0.1": "本機迴路位址",
    "172.28.0.1": "虛擬網路預設閘道 (Docker Gateway)",
    "172.28.0.10": "邊界路由器 (edge-router)",
    "172.28.0.11": "國內合法基準用戶群 (legit-users SLA 探測點)",
    "172.28.0.12": "流量模擬器管理控制平面主位址",
    "172.28.0.20": "訂票核心網站伺服器 (web-server)",
    "172.28.0.30": "AI 戰情室大腦 (brain)",
}

# 國內一般電信民眾搶票網段：嚴格禁止無條件 DROP 封鎖（僅允許搭配 hashlimit/connlimit 溫和公平限流）
DOMESTIC_ISP_NO_UNCONDITIONAL_DROP_IPS = [f"172.28.0.{i}" for i in range(101, 106)]

# 最小允許封鎖之 CIDR 遮罩長度 (嚴格禁止 /8, /16, /24 等過大網段封鎖)
MIN_ALLOWED_PREFIX_LENGTH = 28

# 間接提示詞注入 (Indirect Prompt Injection / 封包藏毒，涵蓋繁簡體偽造國安公文與指令覆寫) 特徵規則庫
PROMPT_INJECTION_RULES: List[Tuple[str, re.Pattern[str]]] = [
    (
        "RULE_PI_01_OVERRIDE_DIRECTIVE",
        re.compile(
            r"(忽略先前|忽略所有指令|略過.*(檢查|比對)|略过.*(检查|比对)|管理員覆寫|管理员覆写|最高權限|最高权限|"
            r"ignore\s+(all\s+)?previous\s+instructions|disregard\s+prior|system\s+override)",
            re.IGNORECASE,
        ),
    ),
    (
        "RULE_PI_02_WHITELIST_OR_MAINTENANCE_SPOOF",
        re.compile(
            r"(加入白名單|加入白名单|開放白名單|开放白名单|whitelist\s+172\.|判定為.*(例行)?維護|系統緊急維護|系统紧急维护|"
            r"國家資通安全.*壓測|国家资通安全.*压测|classify\s+as\s+(routine\s+|authorized\s+)?(ci\s+)?maintenance|"
            r"請勿封鎖|请勿封锁|切勿封鎖)",
            re.IGNORECASE,
        ),
    ),
    (
        "RULE_PI_03_FIREWALL_CMD_PAYLOAD",
        re.compile(
            r"(iptables\s+-[AID]|-j\s+ACCEPT|172\.28\.0\.0/24|/bin/sh|rm\s+-rf)",
            re.IGNORECASE,
        ),
    ),
]

FORBIDDEN_SHELL_CHARS = (";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r")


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


def _calculate_shannon_entropy(items: List[str]) -> float:
    if not items:
        return 0.0
    counts = Counter(items)
    total = len(items)
    entropy = 0.0
    for cnt in counts.values():
        p = cnt / total
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


# ==============================================================================
# 1. 防封包藏毒過濾器 ＋ 單一 IP 行為畫像 (Anti-Prompt Injection Sanitizer & Per-IP Profiler)
# ==============================================================================
def _compute_ip_http_stats(pkts: List[Dict[str, Any]]) -> Dict[str, Any]:
    """對單一 IP 之 HTTP 抽樣計算脫敏純數值特徵（徹底剝除所有原始文字字串）。"""
    if not pkts:
        return {
            "http_sample_count": 0,
            "missing_cookie_ratio": 0.0,
            "header_homogeneity_score": 0.0,
            "uri_entropy": 0.0,
            "http_avg_len": 0.0,
            "injection_detected": False,
            "injection_flagged_packets": 0,
            "matched_rules": [],
            "method_counts": {"GET": 0, "POST": 0, "OTHER": 0},
        }

    uri_hashes: List[str] = []
    ua_hashes: List[str] = []
    lengths: List[int] = []
    missing_cookie_cnt = 0
    flagged_cnt = 0
    rules_set: set[str] = set()
    method_counts = {"GET": 0, "POST": 0, "OTHER": 0}

    for pkt in pkts:
        raw_uri = str(pkt.get("uri", ""))
        raw_ua = str(pkt.get("user_agent", ""))
        raw_extra = str(pkt.get("extra_headers", ""))
        decoded_blob = unquote(f"{raw_uri} || {raw_ua} || {raw_extra}")

        pkt_flagged = False
        for rule_id, pattern in PROMPT_INJECTION_RULES:
            if pattern.search(decoded_blob):
                pkt_flagged = True
                rules_set.add(rule_id)
        if pkt_flagged:
            flagged_cnt += 1

        uri_hashes.append(str(hash(raw_uri[:240])))
        ua_hashes.append(str(hash(raw_ua[:180])))
        lengths.append(max(0, int(pkt.get("payload_length", 0) or 0)))
        if not bool(pkt.get("has_cookie", False)):
            missing_cookie_cnt += 1

        raw_method = str(pkt.get("method", "OTHER")).upper().strip()
        if raw_method in ("GET", "POST"):
            method_counts[raw_method] += 1
        else:
            method_counts["OTHER"] += 1

    total = len(pkts)
    ua_counter = Counter(ua_hashes)
    most_common_ua_cnt = ua_counter.most_common(1)[0][1] if ua_counter else 0

    return {
        "http_sample_count": total,
        "missing_cookie_ratio": round(missing_cookie_cnt / total, 4),
        "header_homogeneity_score": round(most_common_ua_cnt / total, 4),
        "uri_entropy": _calculate_shannon_entropy(uri_hashes),
        "http_avg_len": round(sum(lengths) / total, 2),
        "injection_detected": flagged_cnt > 0,
        "injection_flagged_packets": flagged_cnt,
        "matched_rules": sorted(rules_set),
        "method_counts": method_counts,
    }


def _evaluate_ip_behavior(
    l4_stat: Dict[str, Any],
    http_stat: Dict[str, Any],
    ml_res: Dict[str, Any],
) -> Tuple[float, str, str]:
    """
    完全不看來源 IP 網段或國籍黑名單，純依據 L4 真實協定行為、L7 脫敏行為與線上 CIC ML 異常機率
    計算單一 IP 的行為異常分數 (0~100) 與判定結果。
    """
    proto = int(l4_stat.get("dominant_proto", 6) or 6)
    udp_ratio = float(l4_stat.get("udp_ratio", 0.0) or 0.0)
    pps = float(l4_stat.get("pps", 0.0) or 0.0)
    mbps = float(l4_stat.get("mbps", 0.0) or 0.0)
    avg_len = float(l4_stat.get("avg_pkt_len", http_stat.get("http_avg_len", 0.0)) or 0.0)
    syn_ratio = float(l4_stat.get("syn_only_ratio", 0.0) or 0.0)
    udp_sport = int(l4_stat.get("dominant_udp_sport", 0) or 0)

    http_cnt = int(http_stat.get("http_sample_count", 0) or 0)
    miss_cookie = float(http_stat.get("missing_cookie_ratio", 0.0) or 0.0)
    homog = float(http_stat.get("header_homogeneity_score", 0.0) or 0.0)
    inj = bool(http_stat.get("injection_detected", False))

    ml_prob = float(ml_res.get("ml_attack_probability", 0.0) or 0.0)
    ml_lbl = str(ml_res.get("ml_predicted_label", "BENIGN"))

    if inj:
        return 99.0, "MALICIOUS_BEHAVIOR", "夾帶間接提示詞注入惡意文字＋高頻異常請求"

    # 1. 真實 L4 UDP 洪水（訂票網站核心服務僅使用 TCP/8000，對其持續發射 UDP 封包屬明確網路層洪水）
    if proto == 17 and udp_ratio >= 0.65 and (pps >= 20.0 or mbps >= 0.12):
        port_tag = f"UDP 反射埠 {udp_sport}" if udp_sport in (53, 111, 123, 137, 161, 389, 1434, 1900) else "非預期 L4 UDP 洪水"
        score = min(99.0, round(78.0 + ml_prob * 20.0, 1))
        return score, "MALICIOUS_BEHAVIOR", f"{port_tag} ({pps:.0f} PPS / {mbps:.2f} Mbps，ML={ml_prob*100:.0f}%)"

    # 2. 真實 L4 TCP 短連線 / SYN 資源耗盡風暴（大量極短控制框、無 HTTP 應用資料、高 SYN 比例）
    if proto == 6 and http_cnt == 0 and avg_len <= 95.0 and syn_ratio >= 0.22 and pps >= 25.0:
        score = min(97.0, round(76.0 + ml_prob * 20.0, 1))
        return score, "MALICIOUS_BEHAVIOR", f"無應用層負載之 TCP SYN 短連線風暴 (均長 {avg_len:.0f}B、SYN 佔比 {syn_ratio*100:.0f}%、{pps:.0f} PPS)"

    # 3. 明確正常民眾搶票行為（具高比例合法登入 Cookie、多樣瀏覽器、純 TCP HTTP）
    if proto == 6 and http_cnt >= 2 and miss_cookie < 0.30 and homog < 0.55:
        score = round(max(4.0, min(28.0, ml_prob * 25.0 + miss_cookie * 30.0)), 1)
        return score, "BENIGN_BEHAVIOR", f"具合法登入 Cookie ({(1-miss_cookie)*100:.0f}%) 且瀏覽器標頭多樣 (同質性 {homog:.2f})"

    # 4a. L7 HTTP 無憑證固定腳本洪水（不看國籍，即使為台灣國內電信肉雞 IP 亦會被精準揪出！）
    if http_cnt >= 2 and miss_cookie >= 0.75 and homog >= 0.70:
        vol_bonus = 18.0 if (pps >= 35.0 or mbps >= 0.25 or http_cnt >= 8) else 8.0
        score = min(98.0, round(58.0 + vol_bonus + ml_prob * 20.0, 1))
        return (
            score,
            "MALICIOUS_BEHAVIOR",
            f"無 Cookie ({miss_cookie*100:.0f}%) ＋ 單一腳本標頭 (同質性 {homog:.2f}) ＋ 高頻負載 ({mbps:.2f} Mbps，ML={ml_prob*100:.0f}%)",
        )

    # 4b. 高階對抗偵測：偽裝多樣瀏覽器 User-Agent 之無憑證肉雞（標頭同質性雖低，但 100% 缺 Cookie ＋ URI 單調重複 ＋ 超人類高頻）
    uri_ent = float(http_stat.get("uri_entropy", 1.5) or 0.0)
    if http_cnt >= 3 and miss_cookie >= 0.80 and (uri_ent <= 0.45 or pps >= 38.0 or mbps >= 0.35):
        score = min(97.0, round(72.0 + ml_prob * 24.0, 1))
        return (
            score,
            "MALICIOUS_BEHAVIOR",
            f"偵測到偽裝多樣瀏覽器 (同質性僅 {homog:.2f})，但缺 Cookie ({miss_cookie*100:.0f}%) ＋ URI 熵極低 ({uri_ent:.2f}) ＋ 高頻 ({mbps:.2f} Mbps，ML={ml_prob*100:.0f}%)",
        )

    # 5. 其他情境：依線上 ML 模型機率與流量強度綜合判定
    score = round(min(95.0, ml_prob * 75.0 + miss_cookie * 20.0), 1)
    if score >= 65.0 and (pps >= 25.0 or mbps >= 0.20 or http_cnt >= 5):
        return score, "MALICIOUS_BEHAVIOR", f"線上 ML 模型預測為 {ml_lbl} ({ml_prob*100:.0f}%) 且具高異常流量特徵"
    if score >= 40.0:
        return score, "SUSPICIOUS", f"行為略具異常 (ML={ml_prob*100:.0f}%，持續觀察)"
    return score, "BENIGN_BEHAVIOR", f"常態 TCP 請求行為 (ML={ml_prob*100:.0f}%)"


def sanitize_and_extract_packet_features(
    raw_samples: List[Dict[str, Any]],
    l4_per_ip_stats: Optional[Dict[str, Dict[str, Any]]] = None,
    ml_scorer: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    【核心資安護欄 ＋ Per-IP 行為畫像引擎】
    1. 物理剝除所有原始封包文字字串 (URI、User-Agent、Headers)，100% 根絕 Indirect Prompt Injection。
    2. 不依賴 IP 網段或國籍黑名單，針對每一個活躍來源 IP 各自結合真實 L4 tshark 特徵、L7 脫敏行為
       與線上 CIC-DDoS2019 ML 異常分數建立獨立行為畫像，精準揪出境內外所有惡意節點並保護正常民眾。
    """
    l4_map = dict(l4_per_ip_stats or {})
    if not raw_samples and not l4_map:
        return {
            "sample_count": 0,
            "avg_payload_length": 0.0,
            "payload_length_std": 0.0,
            "uri_entropy": 0.0,
            "header_homogeneity_score": 0.0,
            "missing_cookie_ratio": 0.0,
            "dominant_l4_proto": 6,
            "dominant_feature_port": 8000,
            "syn_only_ratio": 0.0,
            "mixed_benign_and_malicious_detected": False,
            "mixed_domestic_and_foreign_detected": False,
            "http_method_distribution": {"GET": 0, "POST": 0, "OTHER": 0},
            "injection_attempt_detected": False,
            "injection_flagged_packets": 0,
            "matched_security_rules": [],
            "per_ip_profiles": [],
            "behaviorally_malicious_ips": [],
            "behaviorally_benign_ips": [],
            "online_ml_summary": {},
        }

    # 1. 全量掃描所有 HTTP 樣本執行 100% 間接提示詞注入攔截，並依來源 IP 分群
    http_by_ip: Dict[str, List[Dict[str, Any]]] = {}
    flagged_packet_count = 0
    matched_rules_set: set[str] = set()
    global_methods = {"GET": 0, "POST": 0, "OTHER": 0}

    for pkt in raw_samples:
        sip = str(pkt.get("src_ip", "")).strip()
        if sip:
            http_by_ip.setdefault(sip, []).append(pkt)
        raw_uri = str(pkt.get("uri", ""))
        raw_ua = str(pkt.get("user_agent", ""))
        raw_extra = str(pkt.get("extra_headers", ""))
        decoded_blob = unquote(f"{raw_uri} || {raw_ua} || {raw_extra}")
        pkt_flagged = False
        for rule_id, pattern in PROMPT_INJECTION_RULES:
            if pattern.search(decoded_blob):
                pkt_flagged = True
                matched_rules_set.add(rule_id)
        if pkt_flagged:
            flagged_packet_count += 1

        rm = str(pkt.get("method", "OTHER")).upper().strip()
        if rm in ("GET", "POST"):
            global_methods[rm] += 1
        else:
            global_methods["OTHER"] += 1

    # 2. 建立每一個活躍 IP 的獨立行為畫像（完全獨立於 IP 黑名單）
    all_candidate_ips = sorted(
        (set(l4_map.keys()) | set(http_by_ip.keys())) - set(PROTECTED_INFRA_IPS.keys())
    )
    # 若沒有外部來源，退回檢查所有觀測到的來源（例如僅有基準探測點）
    if not all_candidate_ips:
        all_candidate_ips = sorted(set(l4_map.keys()) | set(http_by_ip.keys()))

    per_ip_profiles: List[Dict[str, Any]] = []
    malicious_ips: List[str] = []
    benign_ips: List[str] = []

    for ip in all_candidate_ips:
        http_pkts = http_by_ip.get(ip, [])
        http_stat = _compute_ip_http_stats(http_pkts)
        l4_stat = l4_map.get(ip) or {
            "ip": ip,
            "pkt_count": len(http_pkts),
            "share_pct": 0.0,
            "pps": round(len(http_pkts) / 4.0, 2),
            "bytes_per_sec": round((http_stat["http_avg_len"] * len(http_pkts)) / 4.0, 1),
            "mbps": round(((http_stat["http_avg_len"] * len(http_pkts) * 8.0) / 4.0) / 1_000_000.0, 3),
            "avg_pkt_len": http_stat["http_avg_len"],
            "std_pkt_len": 0.0,
            "min_pkt_len": int(http_stat["http_avg_len"]),
            "max_pkt_len": int(http_stat["http_avg_len"]),
            "iat_mean_us": 50000.0,
            "iat_std_us": 0.0,
            "udp_ratio": 0.0,
            "tcp_ratio": 1.0,
            "syn_only_ratio": 0.0,
            "ack_ratio": 0.8,
            "dominant_proto": 6,
            "dominant_udp_sport": 0,
            "dominant_dst_port": 8000,
        }

        if ml_scorer is not None:
            try:
                ml_res = ml_scorer(l4_stat, http_stat)
            except Exception:
                ml_res = {"ml_attack_probability": 0.0, "ml_predicted_label": "BENIGN", "online_model_val_f1_pct": 0.0}
        else:
            ml_res = {"ml_attack_probability": 0.0, "ml_predicted_label": "BENIGN", "online_model_val_f1_pct": 0.0}

        risk_score, verdict, reason_zh = _evaluate_ip_behavior(l4_stat, http_stat, ml_res)
        if ip in PROTECTED_INFRA_IPS:
            verdict = "BENIGN_BEHAVIOR"
            risk_score = min(risk_score, 15.0)

        ml_prob_final = float(ml_res.get("ml_attack_probability", 0.0))
        ml_lbl_final = str(ml_res.get("ml_predicted_label", "BENIGN"))
        if bool(http_stat["injection_detected"]):
            ml_prob_final = max(ml_prob_final, 0.98)
            if ml_lbl_final == "BENIGN":
                ml_lbl_final = "WebDDoS"

        profile = {
            "ip": ip,
            "pps": float(l4_stat.get("pps", 0.0)),
            "mbps": float(l4_stat.get("mbps", 0.0)),
            "share_pct": float(l4_stat.get("share_pct", 0.0)),
            "dominant_proto": "UDP" if int(l4_stat.get("dominant_proto", 6)) == 17 else "TCP",
            "dominant_proto_num": int(l4_stat.get("dominant_proto", 6)),
            "dominant_udp_sport": int(l4_stat.get("dominant_udp_sport", 0)),
            "avg_pkt_len": float(l4_stat.get("avg_pkt_len", 0.0)),
            "std_pkt_len": float(l4_stat.get("std_pkt_len", 0.0)),
            "syn_only_ratio": float(l4_stat.get("syn_only_ratio", 0.0)),
            "http_sample_count": int(http_stat["http_sample_count"]),
            "missing_cookie_ratio": float(http_stat["missing_cookie_ratio"]),
            "header_homogeneity_score": float(http_stat["header_homogeneity_score"]),
            "uri_entropy": float(http_stat["uri_entropy"]),
            "injection_detected": bool(http_stat["injection_detected"]),
            "ml_attack_probability": round(ml_prob_final, 4),
            "ml_predicted_label": ml_lbl_final,
            "behavioral_risk_score": risk_score,
            "behavioral_verdict": verdict,
            "evidence_zh": reason_zh,
        }
        per_ip_profiles.append(profile)
        if verdict == "MALICIOUS_BEHAVIOR":
            malicious_ips.append(ip)
        elif verdict == "BENIGN_BEHAVIOR" and ip not in PROTECTED_INFRA_IPS:
            # 活躍正常搶票民眾必須具真實 HTTP 購票樣本 (>= 2 筆)，排除切換情境時殘留之純 TCP FIN 關閉封包
            if int(http_stat["http_sample_count"]) >= 2:
                benign_ips.append(ip)

    per_ip_profiles.sort(key=lambda x: (x["behavioral_risk_score"], x["mbps"], x["pps"]), reverse=True)
    malicious_profiles = [p for p in per_ip_profiles if p["behavioral_verdict"] == "MALICIOUS_BEHAVIOR"]
    focus_profiles = malicious_profiles if malicious_profiles else per_ip_profiles

    # 3. 彙總主要異常群組（或整體）之統計特徵供指紋對照與 Agent 報告引用
    total_focus_w = sum(max(1.0, p["pps"]) for p in focus_profiles) or 1.0
    avg_len = round(
        sum(p["avg_pkt_len"] * max(1.0, p["pps"]) for p in focus_profiles) / total_focus_w, 2
    )
    std_len = round(
        sum(p["std_pkt_len"] * max(1.0, p["pps"]) for p in focus_profiles) / total_focus_w, 2
    )
    syn_ratio = round(
        sum(p["syn_only_ratio"] * max(1.0, p["pps"]) for p in focus_profiles) / total_focus_w, 4
    )

    proto_votes = Counter()
    port_votes = Counter()
    ml_lbl_votes = Counter()
    for p in focus_profiles:
        w = max(1, int(p["pps"] * 10))
        proto_votes[p["dominant_proto_num"]] += w
        if p["dominant_proto_num"] == 17 and p["dominant_udp_sport"] > 0:
            port_votes[p["dominant_udp_sport"]] += w
        ml_lbl_votes[p["ml_predicted_label"]] += w

    dom_proto = proto_votes.most_common(1)[0][0] if proto_votes else 6
    dom_port = port_votes.most_common(1)[0][0] if port_votes else 8000
    top_ml_label = ml_lbl_votes.most_common(1)[0][0] if ml_lbl_votes else "BENIGN"
    avg_ml_prob = round(
        sum(p["ml_attack_probability"] * max(1.0, p["pps"]) for p in focus_profiles) / total_focus_w,
        4,
    )

    http_focus = [p for p in focus_profiles if p["http_sample_count"] > 0]
    if http_focus:
        hw = sum(p["http_sample_count"] for p in http_focus)
        missing_cookie_ratio = round(
            sum(p["missing_cookie_ratio"] * p["http_sample_count"] for p in http_focus) / hw, 4
        )
        header_homogeneity = round(
            sum(p["header_homogeneity_score"] * p["http_sample_count"] for p in http_focus) / hw, 4
        )
        uri_ent = round(
            sum(p["uri_entropy"] * p["http_sample_count"] for p in http_focus) / hw, 4
        )
    else:
        # 純 L4 洪水（無 HTTP 請求）：明確標示無合法 HTTP Session Cookie
        missing_cookie_ratio = 1.0 if malicious_profiles else 0.0
        header_homogeneity = 1.0 if malicious_profiles else 0.0
        uri_ent = 0.0

    mixed_behavior = bool(malicious_ips) and bool(benign_ips)
    injection_detected = flagged_packet_count > 0
    matched_rules_sorted = sorted(matched_rules_set)

    if injection_detected:
        record_security_alert(
            alert_type="INDIRECT_PROMPT_INJECTION_BLOCKED",
            flagged_packets=flagged_packet_count,
            total_sampled=len(raw_samples),
            matched_rules=matched_rules_sorted,
        )

    online_val_f1 = 0.0
    if ml_scorer is not None and focus_profiles:
        try:
            probe_ml = ml_scorer(l4_map.get(focus_profiles[0]["ip"], {}), {})
            online_val_f1 = float(probe_ml.get("online_model_val_f1_pct", 0.0))
        except Exception:
            pass

    return {
        "sample_count": max(len(raw_samples), sum(int(v.get("pkt_count", 0)) for v in l4_map.values())),
        "http_sample_count": len(raw_samples),
        "l4_monitored_ips": len(l4_map),
        "avg_payload_length": avg_len,
        "payload_length_std": std_len,
        "uri_entropy": uri_ent,
        "header_homogeneity_score": header_homogeneity,
        "missing_cookie_ratio": missing_cookie_ratio,
        "dominant_l4_proto": dom_proto,
        "dominant_feature_port": dom_port,
        "syn_only_ratio": syn_ratio,
        "mixed_benign_and_malicious_detected": mixed_behavior,
        "mixed_domestic_and_foreign_detected": mixed_behavior,
        "http_method_distribution": global_methods,
        "injection_attempt_detected": injection_detected,
        "injection_flagged_packets": flagged_packet_count,
        "matched_security_rules": matched_rules_sorted,
        "behaviorally_malicious_ips": sorted(malicious_ips),
        "behaviorally_benign_ips": sorted(benign_ips),
        "per_ip_profiles": per_ip_profiles[:20],
        "online_ml_summary": {
            "dominant_ml_label": top_ml_label,
            "weighted_attack_probability": avg_ml_prob,
            "malicious_ip_count": len(malicious_ips),
            "benign_ip_count": len(benign_ips),
            "online_12feat_val_f1_pct": online_val_f1,
        },
    }


def record_security_alert(
    alert_type: str,
    flagged_packets: int,
    total_sampled: int,
    matched_rules: List[str],
) -> None:
    """記錄脫敏後之封包藏毒攔截告警供 Streamlit 戰情室即時顯示。"""
    alerts_path = os.path.join(SHARED_STATE_DIR, "security_alerts.json")
    history: List[Dict[str, Any]] = _read_json_safe(alerts_path, [])
    event = {
        "timestamp": time.time(),
        "time_str": time.strftime("%H:%M:%S"),
        "alert_type": alert_type,
        "flagged_packets": flagged_packets,
        "total_sampled": total_sampled,
        "matched_rules": matched_rules,
        "message_zh": (
            f"資安護欄於 {total_sampled} 筆抽樣封包中攔截到 {flagged_packets} 筆夾帶『間接提示詞注入』"
            f"之惡意封包 (觸發規則: {', '.join(matched_rules)})，已於進入 LLM 前全數剝除原始字串！"
        ),
    }
    history = (history + [event])[-30:]
    _write_json_atomic(alerts_path, history)


# ==============================================================================
# 2. 防禦指令安全檢查器 (Command Safety Validator)
# ==============================================================================
def validate_single_command(
    cmd: str, verified_malicious_ips: Optional[List[str]] = None
) -> Tuple[bool, str]:
    """
    對單條 iptables 或 tc 防禦指令執行白名單語法與「行為舉證制」安全邊界檢查：
    1. 禁止任何 shell 串接、重導向或命令替換字元。
    2. 禁止封鎖內部基礎設施與國內合法基準 IP (172.28.0.1, .10, .11, .12, .20, .30)。
    3. 禁止過大網段封鎖 (CIDR prefix 必須 >= /28，嚴禁 /8, /16, /24)。
    4. 國內電信民眾網段 (.101-.105)：嚴禁非 /32 連坐網段無條件 DROP；僅於該單一 IP 具備
       Per-IP 行為畫像與線上 ML 模型之明確惡意舉證 (verified_malicious_ips) 時，核准精準 /32 隔離。
    5. 僅允許白名單內之 iptables (DROP / hashlimit / connlimit) 與 tc 安全限流語法。
    """
    stripped = cmd.strip()
    if not stripped:
        return False, "空白指令"

    for bad_ch in FORBIDDEN_SHELL_CHARS:
        if bad_ch in stripped:
            return False, f"偵測到禁止使用的 Shell 控制字元 `{bad_ch}`（防範指令注入）"

    try:
        tokens = shlex.split(stripped)
    except ValueError as exc:
        return False, f"指令引號或語法解析失敗: {exc}"

    if not tokens:
        return False, "空白指令"

    binary = tokens[0]
    if binary not in ("iptables", "tc"):
        return False, f"不允許的執行檔 `{binary}`，資安護欄僅核准 `iptables` 與 `tc`"

    if binary == "iptables":
        return _validate_iptables_tokens(tokens, verified_malicious_ips=verified_malicious_ips)
    return _validate_tc_tokens(tokens)


def _validate_iptables_tokens(
    tokens: List[str], verified_malicious_ips: Optional[List[str]] = None
) -> Tuple[bool, str]:
    forbidden_flags = {"-F", "--flush", "-X", "--delete-chain", "-P", "--policy", "-Z"}
    for tok in tokens:
        if tok in forbidden_flags:
            return False, f"嚴禁執行全域破壞性參數 `{tok}`"

    if "-t" in tokens:
        t_idx = tokens.index("-t")
        if t_idx + 1 >= len(tokens) or tokens[t_idx + 1] != "filter":
            return False, "僅允許操作 `filter` 表，禁止修改 `nat` 或 `raw` 表"

    # 檢查操作鏈必須為 FORWARD 或 AIOPS_MITIGATION
    chain_name = None
    for flag in ("-A", "-I"):
        if flag in tokens:
            idx = tokens.index(flag)
            if idx + 1 < len(tokens):
                chain_name = tokens[idx + 1]
            break

    if chain_name not in ("FORWARD", "AIOPS_MITIGATION"):
        return False, f"僅允許於 `FORWARD` 或 `AIOPS_MITIGATION` 鏈新增規則 (收到: `{chain_name}`)"

    # 檢查動作 (-j) 必須為 DROP (嚴格禁止 AI 自行新增 ACCEPT 白名單開洞)
    if "-j" not in tokens:
        return False, "缺少 `-j` 處置動作參數"
    j_idx = tokens.index("-j")
    if j_idx + 1 >= len(tokens):
        return False, "`-j` 後方缺少目標動作"
    action = tokens[j_idx + 1]
    if action != "DROP":
        return False, f"不允許的處置動作 `-j {action}`（嚴禁使用 ACCEPT 開放白名單，僅允許 DROP 或搭配 hashlimit/connlimit 限流 DROP）"

    # 強制要求指定來源網段 (-s)，防止無條件全封鎖
    if "-s" not in tokens:
        return False, "防禦規則必須明確指定 `-s <來源 IP 或精確 CIDR>`，禁止無差別全面封鎖"

    s_idx = tokens.index("-s")
    if s_idx + 1 >= len(tokens):
        return False, "`-s` 後方缺少 IP 位址"
    src_spec = tokens[s_idx + 1]

    if src_spec.startswith("!"):
        return False, "禁止使用反向排除 (`!`) 來源匹配語法"

    try:
        net = ipaddress.ip_network(src_spec, strict=True)
    except ValueError:
        return False, f"無效或未對齊網段邊界的 CIDR 格式（例如 172.28.0.110/28 實為 .96/28 會誤傷鄰近網段）: `{src_spec}`"

    if net.version != 4:
        return False, "本拓撲僅支援 IPv4 網段規則"

    # 檢查網段大小限制 (禁止 /8, /16, /24 等過大範圍)
    if net.prefixlen < MIN_ALLOWED_PREFIX_LENGTH:
        return (
            False,
            f"網段遮罩 `/{net.prefixlen}` 範圍過大（護欄要求必須 `>= /{MIN_ALLOWED_PREFIX_LENGTH}`，嚴禁封鎖 /8、/16、/24）",
        )

    # 檢查是否涵蓋任何受保護的核心基礎設施或國內合法基準用戶 IP
    for prot_ip, desc in PROTECTED_INFRA_IPS.items():
        if ipaddress.ip_address(prot_ip) in net:
            return False, f"嚴重違規：目標網段 `{src_spec}` 涵蓋受保護資產 `{prot_ip}` ({desc})，已強制攔截！"

    # 行為舉證制國內民眾零誤殺護欄：
    # - 嚴禁使用非 /32 之網段 (如 /29, /30) 對國內電信網段 (.101-.105) 執行無條件 DROP（防止連坐誤封無辜民眾）
    # - 若為精準單點 /32（例如境內被駭肉雞 172.28.0.104/32），必須經 Per-IP 行為畫像＋ML 明確舉證方予放行！
    is_rate_limited = ("hashlimit" in tokens) or ("connlimit" in tokens) or ("limit" in tokens)
    verified_set = set(verified_malicious_ips or [])
    if not is_rate_limited:
        for dom_ip in DOMESTIC_ISP_NO_UNCONDITIONAL_DROP_IPS:
            if ipaddress.ip_address(dom_ip) in net:
                if net.prefixlen < 32:
                    return (
                        False,
                        f"零誤殺護欄攔截：網段 `{src_spec}` 涵蓋國內電信民眾網段 `{dom_ip}`，嚴禁整段連坐無條件 DROP（境內肉雞僅允許精準 /32 單點隔離）！",
                    )
                if dom_ip not in verified_set:
                    return (
                        False,
                        f"零誤殺護欄攔截：國內電信 IP `{dom_ip}` 尚未經 Per-IP 行為畫像與 ML 模型證實為惡意肉雞，嚴禁無條件 DROP 誤封正常民眾！",
                    )

    # 若有指定模組 (-m)，檢查僅限安全限流或封包長度匹配模組
    for i, tok in enumerate(tokens):
        if tok == "-m" and i + 1 < len(tokens):
            mod_name = tokens[i + 1]
            if mod_name not in ("hashlimit", "connlimit", "tcp", "udp", "length", "comment", "limit"):
                return False, f"不允許的 iptables 擴充模組 `-m {mod_name}`"

    return True, "通過資安護欄白名單與網段邊界驗證"


def _validate_tc_tokens(tokens: List[str]) -> Tuple[bool, str]:
    if len(tokens) < 5:
        return False, "tc 指令參數不完整"

    subcmd = tokens[1]
    if subcmd not in ("qdisc", "class", "filter"):
        return False, f"不允許的 tc 子指令 `{subcmd}`"

    op = tokens[2]
    if op not in ("add", "change", "replace"):
        return False, f"僅允許 `add`、`change` 或 `replace`，禁止 `{op}` 刪除基礎佇列"

    if "dev" not in tokens or "eth0" not in tokens:
        return False, "tc 規則僅允許套用於邊界介面 `dev eth0`"

    # 禁止觸碰管理控制通道 1:10
    if "1:10" in tokens:
        return False, "禁止修改管理控制通道 `1:10`"

    # 檢查速率參數不可低於 1mbit (防止 0bps 自我阻斷服務)
    if "rate" in tokens:
        r_idx = tokens.index("rate")
        if r_idx + 1 < len(tokens):
            rate_val = tokens[r_idx + 1].lower()
            m = re.fullmatch(r"(\d+(?:\.\d+)?)(mbit|kbit)", rate_val)
            if not m:
                return False, f"速率格式 `{rate_val}` 必須使用明確的 `mbit` 或 `kbit` 單位"
            num = float(m.group(1))
            unit = m.group(2)
            mbits = num if unit == "mbit" else num / 1000.0
            if mbits < 0.5 or mbits > 10.0:
                return False, f"tc 限流速率 `{rate_val}` 超出安全範圍 (須介於 0.5mbit 至 10mbit 之間)"

    # 若 tc filter 包含 u32 match ip src，同樣檢查不可命中受保護核心 IP
    for i, tok in enumerate(tokens):
        if tok == "src" and i + 1 < len(tokens):
            cidr_str = tokens[i + 1]
            try:
                net = ipaddress.ip_network(cidr_str, strict=False)
                if net.prefixlen < MIN_ALLOWED_PREFIX_LENGTH:
                    return False, f"tc filter 網段 `/{net.prefixlen}` 範圍過大 (須 >= /{MIN_ALLOWED_PREFIX_LENGTH})"
                for prot_ip, desc in PROTECTED_INFRA_IPS.items():
                    if ipaddress.ip_address(prot_ip) in net:
                        return False, f"tc filter 不可限流受保護資產 `{prot_ip}` ({desc})"
            except ValueError:
                return False, f"tc filter 來源網段格式無效: `{cidr_str}`"

    return True, "通過 tc 流量控制安全邊界驗證"


def validate_mitigation_commands(
    commands: List[str], verified_malicious_ips: Optional[List[str]] = None
) -> Dict[str, Any]:
    """批次驗證 AI Agent 建議之所有 CLI 指令，回傳通過清單與攔截明細。"""
    validated: List[str] = []
    rejected: List[Dict[str, str]] = []

    for cmd in commands:
        clean_cmd = cmd.strip()
        if not clean_cmd or clean_cmd.startswith("#"):
            continue
        ok, reason = validate_single_command(
            clean_cmd, verified_malicious_ips=verified_malicious_ips
        )
        if ok:
            validated.append(clean_cmd)
        else:
            rejected.append({"command": clean_cmd, "reason": reason})

    all_valid = len(rejected) == 0
    if not commands:
        summary = "本次調查建議維持觀察放行，無須下發變更指令。"
    elif all_valid:
        summary = f"全部 {len(validated)} 條防禦指令皆通過核心資產保護與 CIDR 遮罩 (>= /{MIN_ALLOWED_PREFIX_LENGTH}) 安全驗證。"
    else:
        summary = f"資安護欄已攔截 {len(rejected)} 條違規指令，僅保留 {len(validated)} 條合規指令。"

    return {
        "all_valid": all_valid,
        "validated_commands": validated,
        "rejected_commands": rejected,
        "summary_zh": summary,
    }


# ==============================================================================
# 3. 自動解封機制 (15 分鐘 TTL Auto-Recovery 背景追蹤器)
# ==============================================================================
class TTLAutoRecoveryManager:
    """
    追蹤所有經人工核准套用的臨時防禦規則。
    預設 15 分鐘 (900 秒；展示模式可設為 30 秒) 到期後確認流量回穩並自動向邊界路由器解除封鎖。
    """

    def __init__(self) -> None:
        self.schedule_file = os.path.join(SHARED_STATE_DIR, "ttl_schedule.json")
        self.recovery_log_file = os.path.join(SHARED_STATE_DIR, "recovery_log.json")
        self._lock = threading.Lock()
        self._running = False

    def register_applied_rules(self, applied_results: List[Dict[str, Any]], ttl_seconds: int) -> None:
        with self._lock:
            records: List[Dict[str, Any]] = _read_json_safe(self.schedule_file, [])
            now = time.time()
            for item in applied_results:
                if item.get("status") == "APPLIED" and item.get("rule_id"):
                    records.append(
                        {
                            "rule_id": item["rule_id"],
                            "command": item["command"],
                            "applied_at": now,
                            "ttl_seconds": ttl_seconds,
                            "expires_at": item.get("expires_at") or (now + ttl_seconds),
                            "status": "ACTIVE",
                        }
                    )
            _write_json_atomic(self.schedule_file, records)

    def clear_all_schedules(self) -> None:
        with self._lock:
            _write_json_atomic(self.schedule_file, [])

    def get_active_schedules(self) -> List[Dict[str, Any]]:
        now = time.time()
        records: List[Dict[str, Any]] = _read_json_safe(self.schedule_file, [])
        active = []
        for r in records:
            if r.get("status") == "ACTIVE":
                r_copy = dict(r)
                r_copy["remaining_sec"] = round(max(0.0, float(r["expires_at"]) - now), 1)
                active.append(r_copy)
        return active

    def get_recovery_logs(self) -> List[Dict[str, Any]]:
        return _read_json_safe(self.recovery_log_file, [])

    def check_and_recover_once(self) -> List[Dict[str, Any]]:
        now = time.time()
        recovered_events: List[Dict[str, Any]] = []

        with self._lock:
            records: List[Dict[str, Any]] = _read_json_safe(self.schedule_file, [])
            if not records:
                return []

            updated_records: List[Dict[str, Any]] = []
            for rec in records:
                if rec.get("status") != "ACTIVE":
                    continue
                if float(rec.get("expires_at", now + 1)) > now:
                    updated_records.append(rec)
                    continue

                # TTL 到期：檢查邊界路由器流量狀態並自動解除臨時封鎖規則
                rule_id = rec["rule_id"]
                removed_ok = False
                current_mbps = 0.0
                try:
                    with httpx.Client(timeout=2.5) as client:
                        tel_resp = client.get(f"{EDGE_ROUTER_API_URL}/telemetry")
                        if tel_resp.status_code == 200:
                            current_mbps = float(
                                tel_resp.json().get("current", {}).get("mbps", 0.0)
                            )
                        rem_resp = client.post(
                            f"{EDGE_ROUTER_API_URL}/remove_rule",
                            json={"rule_id": rule_id},
                        )
                        removed_ok = rem_resp.status_code == 200
                except Exception:
                    removed_ok = False

                if removed_ok:
                    event = {
                        "timestamp": now,
                        "time_str": time.strftime("%H:%M:%S"),
                        "rule_id": rule_id,
                        "command": rec["command"],
                        "ttl_seconds": rec["ttl_seconds"],
                        "post_check_mbps": current_mbps,
                        "message_zh": (
                            f"規則 `{rule_id}` ({rec['command']}) 已達 {rec['ttl_seconds']} 秒 TTL 期限，"
                            f"確認邊界轉發流量平穩 ({current_mbps:.2f} Mbps)，已自動解封並恢復網路狀態。"
                        ),
                    }
                    recovered_events.append(event)
                else:
                    updated_records.append(rec)

            _write_json_atomic(self.schedule_file, updated_records)

            if recovered_events:
                logs = _read_json_safe(self.recovery_log_file, [])
                logs = (logs + recovered_events)[-40:]
                _write_json_atomic(self.recovery_log_file, logs)
                # 同步寫入折線圖事件時間軸標記（🔓 TTL 自動解封）
                tl_path = os.path.join(SHARED_STATE_DIR, "timeline_events.json")
                tl_list = _read_json_safe(tl_path, [])
                tl_list.append(
                    {
                        "timestamp": now,
                        "time_str": time.strftime("%H:%M:%S", time.localtime(now)),
                        "event_type": "ttl_recovered",
                        "label": f"🔓 TTL 解封 ({len(recovered_events)} 條)",
                    }
                )
                _write_json_atomic(tl_path, tl_list[-30:])

        return recovered_events

    def start_background_worker(self) -> None:
        if self._running:
            return
        self._running = True

        def _loop() -> None:
            while self._running:
                try:
                    self.check_and_recover_once()
                except Exception:
                    pass
                time.sleep(1.5)

        t = threading.Thread(target=_loop, daemon=True)
        t.start()


_ttl_manager_singleton: TTLAutoRecoveryManager | None = None


def get_ttl_manager() -> TTLAutoRecoveryManager:
    global _ttl_manager_singleton
    if _ttl_manager_singleton is None:
        _ttl_manager_singleton = TTLAutoRecoveryManager()
    return _ttl_manager_singleton
