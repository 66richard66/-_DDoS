FROM python:3.11-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    iptables \
    conntrack \
    tshark \
    iputils-ping \
    net-tools \
    procps \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN pip install --no-cache-dir \
    fastapi==0.115.6 \
    uvicorn==0.34.0 \
    httpx==0.28.1 \
    pydantic==2.10.4

COPY monitor.py /app/monitor.py

EXPOSE 9000

CMD ["python", "/app/monitor.py"]
