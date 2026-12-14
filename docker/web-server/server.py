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
    os.makedirs(SHARED_STATE_DIR, exist_ok=True)
    metrics_path = os.path.join(SHARED_STATE_DIR, "webserver_metrics.json")
    samples_path = os.path.join(SHARED_STATE_DIR, "webserver_samples.json")
    while True:
        try:
            metrics = compute_window_metrics()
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
        await asyncio.sleep(1.0)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_return_routes()
    writer_task = asyncio.create_task(metrics_writer_loop())
    yield
    writer_task.cancel()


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

    # 提取模擬封包之整數 L4 協定、反射來源特徵埠與 SYN 半開標記供脫敏統計器使用
    try:
        proto_num = int(headers_dict.get("x-cic-proto", "6"))
    except ValueError:
        proto_num = 6
    try:
        feature_port = int(headers_dict.get("x-cic-sport", "8000"))
    except ValueError:
        feature_port = 8000
    syn_only = headers_dict.get("x-cic-synonly", "0") == "1"

    content_len = int(headers_dict.get("content-length", "0") or 0)
    if syn_only:
        estimated_payload_len = random.randint(48, 66)
    elif "x-cic-pktbytes" in headers_dict and headers_dict["x-cic-pktbytes"].isdigit():
        estimated_payload_len = int(headers_dict["x-cic-pktbytes"])
    else:
        estimated_payload_len = content_len + len(full_uri) + sum(
            len(k) + len(v) for k, v in headers_dict.items()
        )

    # 抽樣保存請求元資料 (僅供內部封包特徵統計器讀取並由 guardrails 過濾)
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
                "proto_num": proto_num,
                "feature_port": feature_port,
                "syn_only": syn_only,
                "has_cic_meta": ("x-cic-proto" in headers_dict) or ("x-cic-sport" in headers_dict) or ("x-cic-synonly" in headers_dict),
                "extra_headers": " | ".join(
                    f"{k}:{v[:200]}"
                    for k, v in headers_dict.items()
                    if k not in {"host", "connection", "accept-encoding", "content-length"}
                )[:600],
            }
        )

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
