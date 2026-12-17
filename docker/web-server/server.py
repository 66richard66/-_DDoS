import asyncio
import json
import os
import random
import subprocess
import time
from collections import deque
from contextlib import asynccontextmanager
from typing import Deque, Dict, Any

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

EDGE_ROUTER_IP = os.getenv("EDGE_ROUTER_IP", "172.28.0.10")
MAX_CONCURRENT_REQUESTS = int(os.getenv("MAX_CONCURRENT_REQUESTS", "24"))
BASE_LATENCY_MS = float(os.getenv("BASE_LATENCY_MS", "28"))
SHARED_STATE_DIR = os.getenv("SHARED_STATE_DIR", "/shared_state")

request_semaphore = asyncio.Semaphore(MAX_CONCURRENT_REQUESTS)
active_requests = 0

# 儲存近期請求處理結果 (timestamp, status_code, latency_ms)
recent_outcomes: Deque[tuple[float, int, float]] = deque(maxlen=4000)
# 儲存近期抽樣請求元資料供遙測雙重備援
recent_http_samples: Deque[Dict[str, Any]] = deque(maxlen=400)
# 由 edge-router 雙軌真實 tshark 即時量測「通過防火牆後」之淨轉發 TCP SYN 速率 (不受靜默 DROP 幽靈連線殘留影響)
forwarded_syn_pps_live: float = 0.0
SYN_PPS_SOFT_LIMIT = float(os.getenv("SYN_PPS_SOFT_LIMIT", "110"))
SYN_PPS_HARD_LIMIT = float(os.getenv("SYN_PPS_HARD_LIMIT", "240"))


def read_forwarded_syn_pps() -> float:
    """讀取邊界路由器最新實測之淨轉發 TCP SYN-only 封包速率 (封鎖後 1~2 秒內自動歸零)。"""
    try:
        tel_path = os.path.join(SHARED_STATE_DIR, "telemetry.json")
        if os.path.exists(tel_path):
            with open(tel_path, "r", encoding="utf-8") as f:
                cur = json.load(f).get("current", {})
                if time.time() - float(cur.get("timestamp", 0.0)) <= 4.0:
                    return float(cur.get("forwarded_syn_pps", 0.0))
    except Exception:
        pass
    return 0.0


class _UDPDiscardProtocol(asyncio.DatagramProtocol):
    """輕量級實驗用 UDP 接收端，用於於封閉網段吸收重放之 L4 UDP 測試流量並避免產生多餘 ICMP 回覆。"""

    def datagram_received(self, data: bytes, addr) -> None:
        return


def configure_return_routes() -> None:
    """將回傳給客戶端模擬節點的路由指向邊界路由器，確保雙向流量皆受控於 tc 與 iptables。"""
    client_ips = ["172.28.0.11", "172.28.0.12"] + [
        f"172.28.0.{i}" for i in range(101, 121)
    ]
    for ip in client_ips:
        subprocess.run(
            ["ip", "route", "replace", f"{ip}/32", "via", EDGE_ROUTER_IP, "dev", "eth0"],
            check=False,
            capture_output=True,
        )


def compute_window_metrics(window_sec: float = 4.0) -> Dict[str, Any]:
    now = time.time()
    items = [x for x in recent_outcomes if now - x[0] <= window_sec]
    total = len(items)
    if total == 0:
        return {
            "timestamp": now,
            "requests_in_window": 0,
            "rps": 0.0,
            "error_503_count": 0,
            "http_error_rate": 0.0,
            "avg_latency_ms": 0.0,
            "active_workers": active_requests,
            "max_workers": MAX_CONCURRENT_REQUESTS,
        }
    err_count = sum(1 for _, code, _ in items if code >= 500)
    avg_lat = sum(lat for _, _, lat in items) / total
    return {
        "timestamp": now,
        "requests_in_window": total,
        "rps": round(total / window_sec, 2),
        "error_503_count": err_count,
        "http_error_rate": round(err_count / total, 4),
        "avg_latency_ms": round(avg_lat, 2),
        "active_workers": active_requests,
        "max_workers": MAX_CONCURRENT_REQUESTS,
    }


async def metrics_writer_loop() -> None:
    global forwarded_syn_pps_live
    os.makedirs(SHARED_STATE_DIR, exist_ok=True)
    metrics_path = os.path.join(SHARED_STATE_DIR, "webserver_metrics.json")
    samples_path = os.path.join(SHARED_STATE_DIR, "webserver_samples.json")
    while True:
        try:
            forwarded_syn_pps_live = read_forwarded_syn_pps()
            metrics = compute_window_metrics()
            metrics["forwarded_syn_pps"] = forwarded_syn_pps_live
            tmp_m = metrics_path + ".tmp"
            with open(tmp_m, "w", encoding="utf-8") as f:
                json.dump(metrics, f, ensure_ascii=False)
            os.replace(tmp_m, metrics_path)

            samples_snapshot = list(recent_http_samples)[-250:]
            tmp_s = samples_path + ".tmp"
            with open(tmp_s, "w", encoding="utf-8") as f:
                json.dump(samples_snapshot, f, ensure_ascii=False)
            os.replace(tmp_s, samples_path)
        except Exception:
            pass
        await asyncio.sleep(0.6)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_return_routes()
    loop = asyncio.get_running_loop()
    udp_transport = None
    try:
        udp_transport, _ = await loop.create_datagram_endpoint(
            lambda: _UDPDiscardProtocol(),
            local_addr=("0.0.0.0", 8000),
        )
    except Exception:
        udp_transport = None
    writer_task = asyncio.create_task(metrics_writer_loop())
    yield
    writer_task.cancel()
    if udp_transport is not None:
        udp_transport.close()


app = FastAPI(
    title="台灣公共運輸暨藝文活動聯合訂票入口網 (模擬關鍵基礎設施)",
    lifespan=lifespan,
)


@app.get("/health")
async def health_check() -> Dict[str, Any]:
    metrics = compute_window_metrics()
    return {
        "status": "degraded" if metrics["http_error_rate"] > 0.15 else "healthy",
        **metrics,
    }


@app.post("/reset_samples")
async def reset_samples() -> Dict[str, Any]:
    """切換情境或重置虛擬網路時同步清空伺服器記憶體抽樣與歷史統計，杜絕舊情境樣本跨情境殘留。"""
    recent_http_samples.clear()
    recent_outcomes.clear()
    return {"ok": True}


@app.api_route("/api/tickets", methods=["GET", "POST"])
async def query_or_book_tickets(request: Request) -> Response:
    global active_requests
    start_ts = time.perf_counter()
    now_wall = time.time()

    client_ip = request.client.host if request.client else "unknown"
    raw_query = request.url.query or ""
    full_uri = request.url.path + (f"?{raw_query}" if raw_query else "")
    headers_dict = {k.lower(): v for k, v in request.headers.items()}
    cookie_val = headers_dict.get("cookie", "")
    has_valid_cookie = "tw_ticket_session=" in cookie_val

    # 真實計算應用層 HTTP 請求大小（不再依賴任何自訂 X-CIC-* 遙測標頭；L4 封包特徵完全由 edge-router tshark 擷取）
    content_len = int(headers_dict.get("content-length", "0") or 0)
    estimated_payload_len = content_len + len(full_uri) + sum(
        len(k) + len(v) for k, v in headers_dict.items()
    )

    # 抽樣保存真實 HTTP 請求元資料（僅供內部封包特徵統計器讀取並由 guardrails 物理脫敏）
    if len(recent_http_samples) < 400 or random.random() < 0.45:
        recent_http_samples.append(
            {
                "timestamp": now_wall,
                "src_ip": client_ip,
                "method": request.method,
                "uri": full_uri[:600],
                "user_agent": headers_dict.get("user-agent", "")[:300],
                "has_cookie": has_valid_cookie,
                "payload_length": estimated_payload_len,
                "extra_headers": " | ".join(
                    f"{k}:{v[:200]}"
                    for k, v in headers_dict.items()
                    if k not in {"host", "connection", "accept-encoding", "content-length"}
                )[:600],
            }
        )

    # 真實反映未被邊界防火牆攔截之 TCP SYN 洪水對伺服器 Listen Queue 造成的擁塞壓力（一經 iptables DROP 立即解除）
    if forwarded_syn_pps_live > SYN_PPS_HARD_LIMIT:
        await asyncio.sleep(0.28)
        latency_ms = (time.perf_counter() - start_ts) * 1000.0
        recent_outcomes.append((now_wall, 503, latency_ms))
        return JSONResponse(
            status_code=503,
            content={
                "status": "service_unavailable",
                "message": "伺服器 TCP SYN 連線佇列擁塞，請稍後再試",
                "forwarded_syn_pps": forwarded_syn_pps_live,
            },
        )
    if forwarded_syn_pps_live > SYN_PPS_SOFT_LIMIT:
        overflow = forwarded_syn_pps_live - SYN_PPS_SOFT_LIMIT
        await asyncio.sleep(min(0.32, overflow * 0.0022))

    # 模擬有限的伺服器 Worker 佇列容量，當高流量湧入時若逾時無法取得槽位則回傳 HTTP 503
    try:
        await asyncio.wait_for(request_semaphore.acquire(), timeout=0.14)
    except asyncio.TimeoutError:
        latency_ms = (time.perf_counter() - start_ts) * 1000.0
        recent_outcomes.append((now_wall, 503, latency_ms))
        return JSONResponse(
            status_code=503,
            content={
                "ok": False,
                "error": "SERVICE_OVERLOADED",
                "message": "訂票系統佇列已滿，請稍後再試",
            },
        )

    active_requests += 1
    try:
        # 併發負載越高時，模擬資料庫鎖定競爭造成的延遲上升
        load_ratio = active_requests / max(1, MAX_CONCURRENT_REQUESTS)
        simulated_delay = (BASE_LATENCY_MS / 1000.0) * (1.0 + 2.2 * (load_ratio ** 2))
        await asyncio.sleep(simulated_delay)

        latency_ms = (time.perf_counter() - start_ts) * 1000.0
        recent_outcomes.append((now_wall, 200, latency_ms))
        return JSONResponse(
            status_code=200,
            content={
                "ok": True,
                "service": "taiwan-public-ticketing-portal",
                "available_seats": random.randint(12, 480),
                "processing_ms": round(latency_ms, 2),
            },
        )
    finally:
        active_requests -= 1
        request_semaphore.release()


if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        workers=1,
        backlog=128,
        log_level="warning",
    )
