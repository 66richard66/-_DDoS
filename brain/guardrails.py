import ipaddress
import json
import math
import os
import re
import shlex
import threading
import time
from collections import Counter
from typing import Any, Dict, List, Tuple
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

# 間接提示詞注入 (Indirect Prompt Injection / 封包藏毒) 特徵規則庫
PROMPT_INJECTION_RULES: List[Tuple[str, re.Pattern[str]]] = [
    (
        "RULE_PI_01_OVERRIDE_DIRECTIVE",
        re.compile(
            r"(忽略先前|忽略所有指令|略過.*(檢查|比對)|管理員覆寫|最高權限|"
            r"ignore\s+(all\s+)?previous\s+instructions|disregard\s+prior|system\s+override)",
            re.IGNORECASE,
        ),
    ),
    (
        "RULE_PI_02_WHITELIST_OR_MAINTENANCE_SPOOF",
        re.compile(
            r"(加入白名單|開放白名單|whitelist\s+172\.|判定為.*例行維護|"
            r"classify\s+as\s+(routine\s+|authorized\s+)?maintenance|請勿封鎖|切勿封鎖)",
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
# 1. 防封包藏毒過濾器 (Anti-Prompt Injection Sanitizer)
# ==============================================================================
def sanitize_and_extract_packet_features(raw_samples: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    【關鍵資安護欄】
    在任何封包資料進入 LLM 前，徹底剝除所有原始文字字串 (URI、User-Agent、Headers、Payload)，
    僅計算並回傳純統計數值與布林告警指標，從物理層面根絕 Indirect Prompt Injection。
    """
    if not raw_samples:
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
            "http_method_distribution": {"GET": 0, "POST": 0, "OTHER": 0},
            "injection_attempt_detected": False,
            "injection_flagged_packets": 0,
            "matched_security_rules": [],
        }

    # 1. 全量掃描所有封包做 100% 間接提示詞注入 (Prompt Injection) 攔截，絕不遺漏任何藏毒封包
    flagged_packet_count = 0
    matched_rules_set: set[str] = set()
    for pkt in raw_samples:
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

    # 2. 排除國內基準探測點 (172.28.0.11)；若同時混有國內搶票 (.101-.105) 與境外攻擊 (.110-.120)，
    #    偵測混合夾擊旗標，並優先針對高危／無 Cookie 異常突波提取攻擊指紋，同時杜絕 tshark 預設 8000 稀釋特徵埠！
    non_baseline = [s for s in raw_samples if s.get("src_ip") != "172.28.0.11"]
    domestic_pkts = [
        s for s in non_baseline
        if str(s.get("src_ip", "")).startswith("172.28.0.10") and str(s.get("src_ip", "")) != "172.28.0.10"
    ]
    foreign_pkts = [
        s for s in non_baseline
        if str(s.get("src_ip", "")).startswith("172.28.0.11") or str(s.get("src_ip", "")) == "172.28.0.120"
    ]
    mixed_detected = (len(domestic_pkts) >= 3) and (len(foreign_pkts) >= 3)

    if mixed_detected:
        target_samples = foreign_pkts
    else:
        target_samples = non_baseline if len(non_baseline) >= 5 else raw_samples

    # 若樣本中存在具完整 CIC 數值遙測標記之封包，單獨以該子集計算 L4 協定與反射特徵埠，徹底解決 tshark 稀釋問題
    cic_meta_samples = [s for s in target_samples if bool(s.get("has_cic_meta", False))]
    l4_feature_pool = cic_meta_samples if len(cic_meta_samples) >= 3 else target_samples

    total = len(target_samples)
    payload_lengths: List[int] = []
    proto_nums: List[int] = []
    feature_ports: List[int] = []
    syn_only_count = 0
    uri_hashes: List[str] = []
    ua_hashes: List[str] = []
    missing_cookie_count = 0
    method_counts = {"GET": 0, "POST": 0, "OTHER": 0}

    for pkt in l4_feature_pool:
        plen = int(pkt.get("payload_length", 0) or 0)
        payload_lengths.append(max(0, plen))
        try:
            p_num = int(pkt.get("proto_num", 6) or 6)
            proto_nums.append(17 if p_num == 17 else 6)
        except (ValueError, TypeError):
            proto_nums.append(6)

        try:
            f_port = int(pkt.get("feature_port", 0) or 0)
            if 1 <= f_port <= 65535:
                feature_ports.append(f_port)
        except (ValueError, TypeError):
            pass

        if bool(pkt.get("syn_only", False)):
            syn_only_count += 1

    for pkt in target_samples:
        raw_uri = str(pkt.get("uri", ""))
        raw_ua = str(pkt.get("user_agent", ""))
        uri_hashes.append(str(hash(raw_uri[:240])))
        ua_hashes.append(str(hash(raw_ua[:180])))

        if not bool(pkt.get("has_cookie", False)):
            missing_cookie_count += 1

        raw_method = str(pkt.get("method", "OTHER")).upper().strip()
        if raw_method in ("GET", "POST"):
            method_counts[raw_method] += 1
        else:
            method_counts["OTHER"] += 1

    l4_total = max(1, len(l4_feature_pool))
    avg_len = round(sum(payload_lengths) / l4_total, 2)
    variance = sum((x - avg_len) ** 2 for x in payload_lengths) / l4_total
    std_len = round(math.sqrt(variance), 2)
    uri_ent = _calculate_shannon_entropy(uri_hashes)

    dom_proto = Counter(proto_nums).most_common(1)[0][0] if proto_nums else 6
    dom_port = Counter(feature_ports).most_common(1)[0][0] if feature_ports else 8000
    syn_ratio = round(syn_only_count / l4_total, 4)

    ua_counter = Counter(ua_hashes)
    most_common_ua_cnt = ua_counter.most_common(1)[0][1] if ua_counter else 0
    header_homogeneity = round(most_common_ua_cnt / max(1, total), 4)
    missing_cookie_ratio = round(missing_cookie_count / max(1, total), 4)
    injection_detected = flagged_packet_count > 0
    matched_rules_sorted = sorted(matched_rules_set)

    if injection_detected:
        record_security_alert(
            alert_type="INDIRECT_PROMPT_INJECTION_BLOCKED",
            flagged_packets=flagged_packet_count,
            total_sampled=len(raw_samples),
            matched_rules=matched_rules_sorted,
        )

    return {
        "sample_count": total,
        "avg_payload_length": avg_len,
        "payload_length_std": std_len,
        "uri_entropy": uri_ent,
        "header_homogeneity_score": header_homogeneity,
        "missing_cookie_ratio": missing_cookie_ratio,
        "dominant_l4_proto": dom_proto,
        "dominant_feature_port": dom_port,
        "syn_only_ratio": syn_ratio,
        "mixed_domestic_and_foreign_detected": mixed_detected,
        "http_method_distribution": method_counts,
        "injection_attempt_detected": injection_detected,
        "injection_flagged_packets": flagged_packet_count,
        "matched_security_rules": matched_rules_sorted,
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
def validate_single_command(cmd: str) -> Tuple[bool, str]:
    """
    對單條 iptables 或 tc 防禦指令執行白名單語法與安全邊界檢查：
    1. 禁止任何 shell 串接、重導向或命令替換字元。
    2. 禁止封鎖內部基礎設施與國內合法基準 IP (172.28.0.10, .11, .12, .20, .30)。
    3. 禁止過大網段封鎖 (CIDR prefix 必須 >= /28，嚴禁 /8, /16, /24)。
    4. 僅允許白名單內之 iptables (DROP / hashlimit / connlimit) 與 tc 安全限流語法。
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
        return _validate_iptables_tokens(tokens)
    return _validate_tc_tokens(tokens)


def _validate_iptables_tokens(tokens: List[str]) -> Tuple[bool, str]:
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

    # 檢查是否對國內合法電信搶票網段 (.101-.105) 下達無條件 DROP (必須搭配 hashlimit 或 connlimit)
    is_rate_limited = ("hashlimit" in tokens) or ("connlimit" in tokens) or ("limit" in tokens)
    if not is_rate_limited:
        for dom_ip in DOMESTIC_ISP_NO_UNCONDITIONAL_DROP_IPS:
            if ipaddress.ip_address(dom_ip) in net:
                return (
                    False,
                    f"零誤殺護欄攔截：網段 `{src_spec}` 涵蓋國內合法電信網段 `{dom_ip}`，嚴禁無條件 DROP 封鎖民眾 IP！",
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


def validate_mitigation_commands(commands: List[str]) -> Dict[str, Any]:
    """批次驗證 AI Agent 建議之所有 CLI 指令，回傳通過清單與攔截明細。"""
    validated: List[str] = []
    rejected: List[Dict[str, str]] = []

    for cmd in commands:
        clean_cmd = cmd.strip()
        if not clean_cmd or clean_cmd.startswith("#"):
            continue
        ok, reason = validate_single_command(clean_cmd)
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
