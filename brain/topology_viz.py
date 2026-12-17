import json
from typing import Any, Dict

_TOPOLOGY_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8" />
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@500;600;700;800&family=JetBrains+Mono:wght@500;600;700;800&family=Noto+Sans+TC:wght@500;700;800&display=swap" rel="stylesheet" />
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: transparent;
    font-family: "Inter", "Noto Sans TC", -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft JhengHei", sans-serif;
    color: #0F172A;
    overflow: hidden;
    -webkit-font-smoothing: antialiased;
  }
  .mono {
    font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-variant-numeric: tabular-nums;
  }
  .topo-shell {
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 16px;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04), 0 8px 24px rgba(15, 23, 42, 0.03);
    overflow: hidden;
    width: 100%;
  }

  /* 頂部極簡標題與圖例列 */
  .topo-header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    padding: 12px 18px 10px 18px;
    border-bottom: 1px solid #F1F5F9;
    background: linear-gradient(180deg, #FFFFFF 0%, #FAFCFF 100%);
  }
  .title-wrap {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .title-icon {
    width: 28px;
    height: 28px;
    border-radius: 8px;
    background: linear-gradient(135deg, #2563EB 0%, #0EA5E9 100%);
    color: #FFFFFF;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    box-shadow: 0 2px 8px rgba(37, 99, 235, 0.28);
  }
  .title-text {
    font-size: 14.5px;
    font-weight: 800;
    color: #0F172A;
    letter-spacing: -0.2px;
  }
  .title-sub {
    font-size: 11px;
    font-weight: 600;
    color: #64748B;
    margin-left: 2px;
  }
  .live-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    font-weight: 700;
    padding: 3px 10px;
    border-radius: 999px;
    background: #ECFDF5;
    color: #047857;
    border: 1px solid #A7F3D0;
  }
  .live-badge.alert {
    background: #FEF2F2;
    color: #B91C1C;
    border-color: #FECACA;
  }
  .live-badge .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #10B981;
    animation: dotPulse 1.4s infinite;
  }
  .live-badge.alert .dot { background: #EF4444; }
  @keyframes dotPulse {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.35; transform: scale(0.75); }
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    font-size: 11.5px;
    color: #475569;
    font-weight: 600;
  }
  .legend span {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .swatch {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    display: inline-block;
    box-shadow: 0 0 6px currentColor;
  }

  /* 精品點陣光感畫布舞台 */
  .stage {
    position: relative;
    width: 100%;
    height: 326px;
    background-color: #F8FAFC;
    background-image:
      radial-gradient(ellipse 68% 60% at 50% 42%, rgba(255, 255, 255, 0.96) 0%, rgba(241, 245, 249, 0.72) 100%),
      radial-gradient(#CBD5E1 1px, transparent 1px);
    background-size: 100% 100%, 22px 22px;
    overflow: hidden;
  }
  canvas#fxCanvas {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    display: block;
    z-index: 1;
  }
  .nodes-layer {
    position: absolute;
    inset: 0;
    z-index: 2;
    pointer-events: none;
  }

  /* 玻璃態超銳利節點卡片 */
  .node-card {
    position: absolute;
    transform: translate(-50%, -50%);
    background: rgba(255, 255, 255, 0.94);
    backdrop-filter: blur(8px);
    border: 1.4px solid #E2E8F0;
    border-radius: 14px;
    padding: 9px 13px;
    box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04), 0 8px 20px rgba(15, 23, 42, 0.04);
    transition: border-color 0.25s, box-shadow 0.25s, background 0.25s, opacity 0.25s;
  }
  .node-src {
    width: 212px;
    left: 13.5%;
  }
  .node-row {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .icon-box {
    width: 34px;
    height: 34px;
    border-radius: 10px;
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    transition: background 0.25s, color 0.25s;
  }
  .node-meta { min-width: 0; flex: 1; }
  .node-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .node-title {
    font-size: 12.5px;
    font-weight: 800;
    color: #0F172A;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .status-pip {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #CBD5E1;
    flex-shrink: 0;
  }
  .node-sub {
    font-size: 10.3px;
    font-weight: 600;
    color: #64748B;
    margin-top: 2px;
    white-space: nowrap;
  }

  /* 狀態色階主題 */
  .theme-safe {
    border-color: #6EE7B7;
    background: linear-gradient(135deg, rgba(255,255,255,0.97) 0%, rgba(236,253,245,0.95) 100%);
    box-shadow: 0 4px 16px rgba(16, 185, 129, 0.12);
  }
  .theme-safe .icon-box { background: #D1FAE5; color: #059669; }
  .theme-safe .status-pip { background: #10B981; box-shadow: 0 0 6px #10B981; }

  .theme-blue {
    border-color: #93C5FD;
    background: linear-gradient(135deg, rgba(255,255,255,0.97) 0%, rgba(239,246,255,0.95) 100%);
    box-shadow: 0 4px 16px rgba(37, 99, 235, 0.12);
  }
  .theme-blue .icon-box { background: #DBEAFE; color: #2563EB; }
  .theme-blue .status-pip { background: #2563EB; box-shadow: 0 0 6px #3B82F6; }

  .theme-danger {
    border-color: #F87171;
    background: linear-gradient(135deg, rgba(255,255,255,0.97) 0%, rgba(254,242,242,0.96) 100%);
    box-shadow: 0 4px 20px rgba(239, 68, 68, 0.22);
  }
  .theme-danger .icon-box { background: #FEE2E2; color: #DC2626; }
  .theme-danger .status-pip { background: #EF4444; box-shadow: 0 0 7px #EF4444; }

  .theme-purple {
    border-color: #A78BFA;
    background: linear-gradient(135deg, rgba(255,255,255,0.97) 0%, rgba(245,243,255,0.96) 100%);
    box-shadow: 0 4px 20px rgba(124, 58, 237, 0.22);
  }
  .theme-purple .icon-box { background: #EDE9FE; color: #7C3AED; }
  .theme-purple .status-pip { background: #7C3AED; box-shadow: 0 0 7px #7C3AED; }

  .theme-idle {
    border-color: #E2E8F0;
    background: rgba(255, 255, 255, 0.88);
    opacity: 0.86;
  }
  .theme-idle .icon-box { background: #F1F5F9; color: #64748B; }

  /* 中央核心：SVG 環形頻寬儀表路由器 */
  .router-hub {
    position: absolute;
    left: 50%;
    top: 41%;
    transform: translate(-50%, -50%);
    width: 146px;
    height: 146px;
    border-radius: 50%;
    background: rgba(255, 255, 255, 0.96);
    box-shadow: 0 6px 24px rgba(15, 23, 42, 0.08), inset 0 0 0 1px #E2E8F0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
  }
  .router-ring-svg {
    position: absolute;
    inset: 0;
    width: 146px;
    height: 146px;
    transform: rotate(-90deg);
  }
  .router-inner {
    position: relative;
    z-index: 2;
    text-align: center;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 2px;
  }
  .router-icon-circle {
    width: 30px;
    height: 30px;
    border-radius: 9px;
    background: #EFF6FF;
    color: #1D4ED8;
    display: flex;
    align-items: center;
    justify-content: center;
    margin-bottom: 1px;
  }
  .router-name {
    font-size: 12px;
    font-weight: 800;
    color: #0F172A;
    line-height: 1.15;
  }
  .router-ip {
    font-size: 10px;
    font-weight: 600;
    color: #64748B;
  }
  .router-rate {
    font-size: 11.5px;
    font-weight: 800;
    color: #059669;
    margin-top: 2px;
  }

  /* 路由器頂部防護盾徽章 */
  .shield-pill {
    position: absolute;
    left: 50%;
    top: 9.5%;
    transform: translate(-50%, -50%);
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 13px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 700;
    white-space: nowrap;
    border: 1px solid #E2E8F0;
    background: rgba(255, 255, 255, 0.95);
    color: #475569;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.05);
  }
  .shield-pill.active {
    border-color: #7DD3FC;
    background: linear-gradient(90deg, #F0F9FF 0%, #EFF6FF 100%);
    color: #0369A1;
    box-shadow: 0 3px 12px rgba(2, 132, 199, 0.18);
  }
  .shield-pill.warn {
    border-color: #FCA5A5;
    background: #FEF2F2;
    color: #B91C1C;
  }

  /* 10 Mbps 專線即時容量膠囊 */
  .link-pill {
    position: absolute;
    left: 69.5%;
    top: 30%;
    transform: translate(-50%, -50%);
    padding: 3px 11px;
    border-radius: 999px;
    font-size: 10.8px;
    font-weight: 700;
    background: rgba(255, 255, 255, 0.95);
    border: 1px solid #CBD5E1;
    color: #334155;
    white-space: nowrap;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.05);
  }
  .link-pill.congested {
    background: #FEF2F2;
    border-color: #EF4444;
    color: #B91C1C;
    box-shadow: 0 3px 14px rgba(239, 68, 68, 0.25);
    animation: pulseScale 0.95s infinite;
  }
  @keyframes pulseScale {
    0%, 100% { transform: translate(-50%, -50%) scale(1); }
    50% { transform: translate(-50%, -50%) scale(1.05); }
  }

  /* 右側訂票網站核心卡 */
  .node-web {
    left: 87.5%;
    top: 41%;
    width: 192px;
    padding: 12px 14px;
    text-align: center;
    border-radius: 16px;
    border-width: 1.8px;
  }
  .node-web.overload {
    animation: microShake 0.34s infinite;
  }
  @keyframes microShake {
    0%, 100% { transform: translate(-50%, -50%); }
    25% { transform: translate(calc(-50% - 1.6px), -50%); }
    75% { transform: translate(calc(-50% + 1.6px), -50%); }
  }
  .web-head {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
  }
  .sla-val {
    font-size: 24px;
    font-weight: 800;
    letter-spacing: -0.6px;
    margin: 5px 0 3px 0;
    line-height: 1.05;
  }
  .sla-safe { color: #059669; }
  .sla-warn { color: #D97706; }
  .sla-crit { color: #DC2626; }

  /* 下方 AI Agent 大腦卡 */
  .node-brain {
    left: 50%;
    top: 85.5%;
    width: 316px;
    padding: 8px 14px;
    border-radius: 12px;
  }

  /* 底部即時數據微條 */
  .ticker-bar {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    border-top: 1px solid #F1F5F9;
    background: #FFFFFF;
  }
  .ticker-cell {
    padding: 8px 16px;
    border-right: 1px solid #F1F5F9;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .ticker-cell:last-child { border-right: none; }
  .ticker-lbl {
    font-size: 11px;
    font-weight: 600;
    color: #64748B;
  }
  .ticker-val {
    font-size: 12.5px;
    font-weight: 800;
    color: #0F172A;
  }
</style>
</head>
<body>
<div class="topo-shell">
  <!-- 頂部列 -->
  <div class="topo-header">
    <div class="title-wrap">
      <span class="title-icon">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="12" cy="12" r="2"/><path d="M16.24 7.76a6 6 0 0 1 0 8.49m-8.48-.01a6 6 0 0 1 0-8.49m11.31-2.82a10 10 0 0 1 0 14.14m-14.14 0a10 10 0 0 1 0-14.14"/>
        </svg>
      </span>
      <span class="title-text">虛擬網路即時封包粒子流拓撲</span>
      <span class="title-sub mono">172.28.0.0/24</span>
      <span class="live-badge mono" id="liveBadge"><span class="dot"></span><span id="liveText">LIVE 60fps</span></span>
    </div>
    <div class="legend">
      <span><b class="swatch" style="background:#10B981;color:#10B981;"></b>正常用戶</span>
      <span><b class="swatch" style="background:#2563EB;color:#2563EB;"></b>國內搶票</span>
      <span><b class="swatch" style="background:#EA580C;color:#EA580C;"></b>UDP 反射</span>
      <span><b class="swatch" style="background:#DC2626;color:#DC2626;"></b>肉雞 / L7 / SYN</span>
      <span><b class="swatch" style="background:#7C3AED;color:#7C3AED;"></b>封包藏毒</span>
      <span><b class="swatch" style="background:#0284C7;color:#0284C7;"></b>護盾攔截</span>
    </div>
  </div>

  <!-- 雙層動態舞台 -->
  <div class="stage" id="stage">
    <canvas id="fxCanvas"></canvas>
    <div class="nodes-layer">
      <!-- 頂部防護盾膠囊 -->
      <div class="shield-pill" id="shieldPill">edge-router · 常態監控中</div>

      <!-- 左上：正常基準用戶 -->
      <div class="node-card node-src theme-safe" id="nodeLegit" style="top:19%;">
        <div class="node-row">
          <div class="icon-box">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><polyline points="16 11 18 13 22 9"/>
            </svg>
          </div>
          <div class="node-meta">
            <div class="node-head"><span class="node-title">正常基準用戶</span><span class="status-pip"></span></div>
            <div class="node-sub mono">172.28.0.11 · SLA 探測</div>
          </div>
        </div>
      </div>

      <!-- 左中：台灣國內電信 -->
      <div class="node-card node-src theme-idle" id="nodeDom" style="top:50%;">
        <div class="node-row">
          <div class="icon-box">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/>
            </svg>
          </div>
          <div class="node-meta">
            <div class="node-head"><span class="node-title" id="domTitle">台灣國內電信</span><span class="status-pip"></span></div>
            <div class="node-sub mono" id="domSub">172.28.0.101 - .105</div>
          </div>
        </div>
      </div>

      <!-- 左下：境外來源節點 -->
      <div class="node-card node-src theme-idle" id="nodeFor" style="top:81%;">
        <div class="node-row">
          <div class="icon-box">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
            </svg>
          </div>
          <div class="node-meta">
            <div class="node-head"><span class="node-title" id="forTitle">境外來源節點</span><span class="status-pip"></span></div>
            <div class="node-sub mono" id="forSub">172.28.0.110 - .120</div>
          </div>
        </div>
      </div>

      <!-- 中央：SVG 環形頻寬儀表路由器 -->
      <div class="router-hub" id="routerHub">
        <svg class="router-ring-svg" viewBox="0 0 146 146">
          <circle cx="73" cy="73" r="65" fill="none" stroke="#E2E8F0" stroke-width="6.5" />
          <circle id="routerRingArc" cx="73" cy="73" r="65" fill="none" stroke="#10B981" stroke-width="6.5"
            stroke-linecap="round" stroke-dasharray="408.4" stroke-dashoffset="392"
            style="transition: stroke-dashoffset 0.45s ease, stroke 0.3s ease;" />
        </svg>
        <div class="router-inner">
          <div class="router-icon-circle" id="routerIconBox">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            </svg>
          </div>
          <div class="router-name">邊界路由器</div>
          <div class="router-ip mono">.10 · tshark</div>
          <div class="router-rate mono" id="routerRate">0.00 Mbps</div>
        </div>
      </div>

      <!-- 10 Mbps 專線膠囊 -->
      <div class="link-pill mono" id="linkPill">10 Mbps TBF · 0.00 Mbps</div>

      <!-- 右側：訂票網站核心 -->
      <div class="node-card node-web theme-safe" id="nodeWeb">
        <div class="web-head">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#0F172A" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
            <rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>
          </svg>
          <span class="node-title">訂票網站核心 (.20)</span>
        </div>
        <div class="sla-val mono sla-safe" id="webSla">100.0%</div>
        <div class="node-sub mono" id="webMeta">服務穩定 · RTT 26ms</div>
      </div>

      <!-- 下方：AI Agent 大腦 -->
      <div class="node-card node-brain theme-idle" id="nodeBrain">
        <div class="node-row">
          <div class="icon-box" style="width:30px;height:30px;border-radius:8px;">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/>
            </svg>
          </div>
          <div class="node-meta">
            <div class="node-head"><span class="node-title">AI Agent 防禦大腦 (.30)</span><span class="status-pip"></span></div>
            <div class="node-sub" id="brainSub">線上 12 維 ML ＋ RAG ＋ 行為舉證護欄</div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- 底部即時遙測微條 -->
  <div class="ticker-bar">
    <div class="ticker-cell">
      <span class="ticker-lbl">邊界入向總流</span>
      <span class="ticker-val mono" id="tkIngress">0.00 Mbps</span>
    </div>
    <div class="ticker-cell">
      <span class="ticker-lbl">核心淨轉發</span>
      <span class="ticker-val mono" id="tkFwd">0.00 Mbps · 0 PPS</span>
    </div>
    <div class="ticker-cell">
      <span class="ticker-lbl">iptables 累計攔截</span>
      <span class="ticker-val mono" id="tkDrop" style="color:#0369A1;">0 封包 (0.0 MB)</span>
    </div>
    <div class="ticker-cell">
      <span class="ticker-lbl">合法用戶延遲</span>
      <span class="ticker-val mono" id="tkRtt" style="color:#059669;">26 ms</span>
    </div>
  </div>
</div>

<script>
(() => {
  const stage = document.getElementById("stage");
  const canvas = document.getElementById("fxCanvas");
  const ctx = canvas.getContext("2d");

  const elLiveBadge = document.getElementById("liveBadge");
  const elLiveText = document.getElementById("liveText");
  const elShieldPill = document.getElementById("shieldPill");
  const elNodeDom = document.getElementById("nodeDom");
  const elDomTitle = document.getElementById("domTitle");
  const elDomSub = document.getElementById("domSub");
  const elNodeFor = document.getElementById("nodeFor");
  const elForTitle = document.getElementById("forTitle");
  const elForSub = document.getElementById("forSub");
  const elRingArc = document.getElementById("routerRingArc");
  const elRouterIconBox = document.getElementById("routerIconBox");
  const elRouterRate = document.getElementById("routerRate");
  const elLinkPill = document.getElementById("linkPill");
  const elNodeWeb = document.getElementById("nodeWeb");
  const elWebSla = document.getElementById("webSla");
  const elWebMeta = document.getElementById("webMeta");
  const elNodeBrain = document.getElementById("nodeBrain");
  const elBrainSub = document.getElementById("brainSub");

  const elTkIngress = document.getElementById("tkIngress");
  const elTkFwd = document.getElementById("tkFwd");
  const elTkDrop = document.getElementById("tkDrop");
  const elTkRtt = document.getElementById("tkRtt");

  let state = __INITIAL_SNAPSHOT_JSON__;
  let W = 980, H = 326;
  let dpr = Math.max(window.devicePixelRatio || 1, 2);

  function resize() {
    const rect = stage.getBoundingClientRect();
    W = Math.max(620, rect.width);
    H = Math.max(310, rect.height);
    dpr = Math.max(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  resize();
  window.addEventListener("resize", resize);

  function isDomBotScenario(scen) {
    return scen === "domestic_botnet_l7" || scen === "domestic_botnet_udp" || scen === "spoofed_ua_botnet";
  }

  function syncDOM() {
    const scen = String(state.scenario || "idle");
    const sub = String(state.cic_subtype || "");
    const subLow = sub.toLowerCase();
    const isDomBot = isDomBotScenario(scen);
    const isSpoof = scen === "spoofed_ua_botnet";
    const isFlash = scen === "flash_crowd" || scen === "mixed_attack" || subLow === "benign";
    const isForeignAtk =
      (scen === "ddos_flood" || scen === "poisoned_payload" || scen === "mixed_attack" || scen === "multi_wave_evasion" || scen.startsWith("cic_"))
      && subLow !== "benign";
    const isPoison = scen === "poisoned_payload" || Boolean(state.injection_detected);

    const mbps = Number(state.mbps || 0);
    const ingressMbps = Math.max(mbps, Number(state.ingress_mbps || 0));
    const limit = Math.max(1, Number(state.bandwidth_limit_mbps || 10));
    const util = Math.min(1.0, mbps / limit);
    const pps = Math.round(Number(state.pps || 0));
    const sla = Number(state.legit_sla_pct ?? 100);
    const rtt = Math.round(Number(state.legit_rtt_ms ?? 26));
    const errPct = Math.round(Number(state.http_error_rate || 0) * 100);
    const activeRules = Number(state.active_rules_count || 0);
    const droppedPkts = Number(state.mitigation_dropped_packets || 0);
    const droppedMb = Number(state.mitigation_dropped_mb || 0);
    const incStatus = String(state.incident_status || "idle");
    const underHeavyLoad = (mbps >= limit * 0.78) || (sla < 70);

    elLiveBadge.className = "live-badge mono" + (underHeavyLoad ? " alert" : "");
    elLiveText.textContent = underHeavyLoad
      ? `警戒 · 入向 ${ingressMbps.toFixed(1)} Mbps`
      : `LIVE · ${mbps.toFixed(2)} Mbps`;

    // 國內節點
    if (isDomBot) {
      elNodeDom.className = "node-card node-src theme-danger";
      elDomTitle.textContent = isSpoof ? "民眾 ＋ 偽裝 UA ORB 肉雞" : "民眾 ＋ 境內 ORB 肉雞";
      elDomSub.textContent = ".101-103 民眾 / .104-105 遭駭跳板";
    } else if (isFlash) {
      elNodeDom.className = "node-card node-src theme-blue";
      elDomTitle.textContent = "國內正常搶票人潮";
      elDomSub.textContent = "172.28.0.101 - .105 (合法)";
    } else {
      elNodeDom.className = "node-card node-src theme-idle";
      elDomTitle.textContent = "台灣國內電信";
      elDomSub.textContent = "172.28.0.101 - .105 (待機)";
    }

    // 境外節點
    if (isForeignAtk) {
      elNodeFor.className = "node-card node-src " + (isPoison ? "theme-purple" : "theme-danger");
      const waveTag = String(state.wave_phase || "");
      if (scen === "multi_wave_evasion") {
        const isW2 = waveTag.includes("WAVE_2");
        elForTitle.textContent = isW2 ? "灰區多波段 Wave 2 · WebDDoS" : "灰區多波段 Wave 1 · DrDoS_DNS";
        elForSub.textContent = isW2 ? ".115-.120 逃逸接力" : ".110-.114 反射首波";
      } else {
        elForTitle.textContent = isPoison ? "偽造公文封包藏毒" : `境外灰區 ${sub || "DDoS"}`;
        elForSub.textContent = `.110-.120 · ${ingressMbps.toFixed(1)} Mbps`;
      }
    } else {
      elNodeFor.className = "node-card node-src theme-idle";
      elForTitle.textContent = "境外灰區跳板";
      elForSub.textContent = "172.28.0.110 - .120 (待機)";
    }

    // SVG 環形頻寬儀表
    const circ = 408.4;
    const offset = circ * (1 - Math.max(0.04, util));
    const ringColor = util >= 0.80 ? "#EF4444" : (util >= 0.45 ? "#F59E0B" : "#10B981");
    elRingArc.setAttribute("stroke-dashoffset", offset.toFixed(1));
    elRingArc.setAttribute("stroke", ringColor);
    elRouterRate.textContent = `${mbps.toFixed(2)} Mbps`;
    elRouterRate.style.color = ringColor;

    if (activeRules > 0) {
      elRouterIconBox.style.background = "#E0F2FE";
      elRouterIconBox.style.color = "#0284C7";
      elShieldPill.className = "shield-pill active mono";
      elShieldPill.textContent = `防護盾啟動 · 已攔截 ${droppedPkts.toLocaleString()} 封包 (${droppedMb.toFixed(1)} MB)`;
    } else if (underHeavyLoad) {
      elRouterIconBox.style.background = "#FEE2E2";
      elRouterIconBox.style.color = "#DC2626";
      elShieldPill.className = "shield-pill warn";
      elShieldPill.textContent = "邊界專線過載 · 尚無封鎖規則";
    } else {
      elRouterIconBox.style.background = "#ECFDF5";
      elRouterIconBox.style.color = "#059669";
      elShieldPill.className = "shield-pill";
      elShieldPill.textContent = "edge-router · 常態監控中";
    }

    const congested = mbps >= limit * 0.78;
    const isDegraded = limit <= 4.5;
    const capLbl = isDegraded ? `⚠️ 海纜降載 ${limit.toFixed(0)} Mbps` : `${limit.toFixed(0)} Mbps 專線`;
    elLinkPill.className = "link-pill mono" + ((congested || isDegraded) ? " congested" : "");
    elLinkPill.textContent = congested
      ? `${limit.toFixed(0)} Mbps 飽和 · ${mbps.toFixed(2)} Mbps`
      : `${capLbl} · ${mbps.toFixed(2)} Mbps`;

    elWebSla.textContent = `${sla.toFixed(1)}%`;
    if (sla >= 85) {
      elNodeWeb.className = "node-card node-web theme-safe";
      elWebSla.className = "sla-val mono sla-safe";
      elWebMeta.textContent = `服務穩定 · RTT ${rtt}ms`;
    } else if (sla >= 45) {
      elNodeWeb.className = "node-card node-web theme-danger";
      elWebSla.className = "sla-val mono sla-warn";
      elWebMeta.textContent = `擁塞延遲 ${rtt}ms · 503 ${errPct}%`;
    } else {
      elNodeWeb.className = "node-card node-web theme-danger overload";
      elWebSla.className = "sla-val mono sla-crit";
      elWebMeta.textContent = `過載中斷 · RTT ${rtt}ms`;
    }

    if (incStatus === "investigating") {
      elNodeBrain.className = "node-card node-brain theme-blue";
      elBrainSub.textContent = "正在執行 4 項工具取證 ＋ 線上 ML 推理...";
    } else if (activeRules > 0) {
      elNodeBrain.className = "node-card node-brain theme-safe";
      elBrainSub.textContent = `護欄驗證通過 · ${activeRules} 條規則精準防禦中`;
    } else if (incStatus === "awaiting_approval") {
      elNodeBrain.className = "node-card node-brain theme-danger";
      elBrainSub.textContent = "已產出針對性防禦方案 · 等待一鍵核准";
    } else {
      elNodeBrain.className = "node-card node-brain theme-idle";
      elBrainSub.textContent = "線上 12 維 ML ＋ RAG ＋ 行為舉證護欄";
    }

    // 底部遙測微條
    elTkIngress.textContent = `${ingressMbps.toFixed(2)} Mbps`;
    elTkIngress.style.color = ingressMbps >= 8.0 ? "#DC2626" : "#0F172A";
    elTkFwd.textContent = `${mbps.toFixed(2)} Mbps · ${pps.toLocaleString()} PPS`;
    elTkDrop.textContent = `${droppedPkts.toLocaleString()} 封包 (${droppedMb.toFixed(1)} MB)`;
    elTkRtt.textContent = `${rtt} ms`;
    elTkRtt.style.color = rtt > 220 ? "#DC2626" : (rtt > 100 ? "#D97706" : "#059669");
  }
  syncDOM();

  async function pollSnapshot() {
    const host = window.location.hostname || "localhost";
    const url = `http://${host}:9002/topology_snapshot`;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 900);
    try {
      const resp = await fetch(url, { signal: ctrl.signal, cache: "no-store" });
      if (resp.ok) {
        const data = await resp.json();
        state = Object.assign(state, data);
        syncDOM();
      }
    } catch (err) {
      // 保留內嵌快照平滑運作
    } finally {
      clearTimeout(timer);
    }
  }
  setInterval(pollSnapshot, 1000);
  setTimeout(pollSnapshot, 250);

  // ============================================================================
  // 60fps 彗星光束粒子、多層掃描電藍能量護盾與撞擊漣漪引擎
  // ============================================================================
  const particles = [];
  const sparks = [];
  const ripples = [];
  const brainPulses = [];
  let shieldFlash = 0;

  function getAnchors() {
    const srcRightX = W * 0.135 + 106;
    const routerX = W * 0.50;
    const routerY = H * 0.41;
    const routerLeftX = routerX - 75;
    const routerRightX = routerX + 75;
    const webLeftX = W * 0.875 - 96;
    const webCenterX = W * 0.875;
    const brainTopY = H * 0.855 - 24;

    return {
      legit:   { x: srcRightX, y: H * 0.19 },
      dom:     { x: srcRightX, y: H * 0.50 },
      foreign: { x: srcRightX, y: H * 0.81 },
      routerL: { x: routerLeftX, y: routerY },
      routerR: { x: routerRightX, y: routerY },
      routerC: { x: routerX, y: routerY },
      webL:    { x: webLeftX, y: routerY },
      webC:    { x: webCenterX, y: routerY },
      brainT:  { x: routerX, y: brainTopY },
    };
  }

  function quadPt(p0, cp, p1, t) {
    const mt = 1 - t;
    return {
      x: mt * mt * p0.x + 2 * mt * t * cp.x + t * t * p1.x,
      y: mt * mt * p0.y + 2 * mt * t * cp.y + t * t * p1.y,
    };
  }

  function spawnShieldImpact(x, y, color) {
    shieldFlash = Math.min(1.0, shieldFlash + 0.32);
    ripples.push({ x, y, r: 4, life: 1.0, color });
    for (let i = 0; i < 7; i++) {
      const ang = Math.PI + (Math.random() - 0.5) * 1.85;
      const spd = 1.6 + Math.random() * 3.2;
      sparks.push({
        x, y,
        vx: Math.cos(ang) * spd,
        vy: Math.sin(ang) * spd,
        r: 1.7 + Math.random() * 1.7,
        life: 1.0,
        color,
      });
    }
  }

  function spawnParticles(dtSec) {
    const scen = String(state.scenario || "idle");
    const sub = String(state.cic_subtype || "").toLowerCase();
    const hasShield = Number(state.active_rules_count || 0) > 0;
    const ingressMbps = Math.max(Number(state.ingress_mbps || 0), Number(state.mbps || 0));
    const sla = Number(state.legit_sla_pct ?? 100);

    // 1. 基準正常用戶（翡翠綠）
    if (Math.random() < dtSec * 4.5) {
      particles.push({
        lane: "legit", stage: 0, t: 0,
        speed: sla < 60 ? 0.45 : 0.84,
        r: 3.9, tail: 0.08,
        color: "#10B981", glow: "rgba(16, 185, 129, 0.45)",
        kind: "benign", malicious: false, dropAtShield: false,
      });
    }

    // 2. 國內電信：搶票藍光流 ＋ 境內肉雞（含偽裝 UA）紅／橘光球
    const isFlash = scen === "flash_crowd" || scen === "mixed_attack" || sub === "benign";
    const isDomBot = isDomBotScenario(scen);

    if (isFlash || isDomBot) {
      if (Math.random() < dtSec * (isDomBot ? 5.2 : 9.0)) {
        particles.push({
          lane: "dom", stage: 0, t: 0,
          speed: sla < 60 ? 0.48 : 0.88,
          r: 3.9, tail: 0.085,
          color: "#2563EB", glow: "rgba(37, 99, 235, 0.45)",
          kind: "benign", malicious: false, dropAtShield: false,
        });
      }
    }

    if (isDomBot) {
      const isUdp = scen === "domestic_botnet_udp";
      const rate = Math.min(30, Math.max(15, ingressMbps * 2.3));
      if (Math.random() < dtSec * rate) {
        particles.push({
          lane: "dom", stage: 0, t: 0,
          speed: isUdp ? 1.28 : 1.12,
          r: isUdp ? 5.4 : 4.5,
          tail: isUdp ? 0.13 : 0.10,
          color: isUdp ? "#EA580C" : "#DC2626",
          glow: isUdp ? "rgba(234, 88, 12, 0.65)" : "rgba(220, 38, 38, 0.65)",
          kind: isUdp ? "udp" : "l7",
          malicious: true, dropAtShield: hasShield,
        });
      }
    }

    // 3. 境外攻擊群
    const isForeignAtk =
      (scen === "ddos_flood" || scen === "poisoned_payload" || scen === "mixed_attack" || scen === "cic_replay" || scen === "multi_wave_evasion" || scen.startsWith("cic_"))
      && sub !== "benign";

    if (isForeignAtk) {
      const isPoison = scen === "poisoned_payload" || Boolean(state.injection_detected);
      const isSyn = sub === "syn";
      const isUdp = !isPoison && !isSyn && sub !== "webddos" && scen !== "ddos_flood";
      const rate = Math.min(40, Math.max(18, ingressMbps * 2.6 + 10));
      if (Math.random() < dtSec * rate) {
        particles.push({
          lane: "foreign", stage: 0, t: 0,
          speed: isSyn ? 1.62 : (isUdp ? 1.26 : 1.08),
          r: isSyn ? 3.1 : (isUdp ? 5.6 : 4.6),
          tail: isSyn ? 0.16 : (isUdp ? 0.13 : 0.10),
          color: isPoison ? "#7C3AED" : (isUdp ? "#EA580C" : "#DC2626"),
          glow: isPoison
            ? "rgba(124, 58, 237, 0.68)"
            : (isUdp ? "rgba(234, 88, 12, 0.65)" : "rgba(220, 38, 38, 0.65)"),
          kind: isSyn ? "syn" : (isPoison ? "poison" : (isUdp ? "udp" : "l7")),
          malicious: true, dropAtShield: hasShield,
        });
      }
    }

    // 4. AI 大腦遙測脈衝
    const incStatus = String(state.incident_status || "idle");
    if (incStatus === "investigating" || hasShield || isForeignAtk || isDomBot) {
      if (Math.random() < dtSec * (incStatus === "investigating" ? 6.0 : 2.0)) {
        brainPulses.push({
          t: 0,
          dir: Math.random() < 0.5 ? 1 : -1,
          color: incStatus === "investigating" ? "#2563EB" : "#0EA5E9",
        });
      }
    }

    if (particles.length > 250) particles.splice(0, particles.length - 250);
  }

  function drawPathsAndShield(A, nowMs) {
    const scen = String(state.scenario || "idle");
    const sub = String(state.cic_subtype || "").toLowerCase();
    const isDomBot = isDomBotScenario(scen);
    const isForeignAtk =
      (scen === "ddos_flood" || scen === "poisoned_payload" || scen === "mixed_attack" || scen === "multi_wave_evasion" || scen.startsWith("cic_"))
      && sub !== "benign";
    const mbps = Number(state.mbps || 0);
    const limit = Math.max(1, Number(state.bandwidth_limit_mbps || 10));
    const congested = mbps >= limit * 0.78;
    const hasShield = Number(state.active_rules_count || 0) > 0;
    const sla = Number(state.legit_sla_pct ?? 100);

    const lanes = [
      { p0: A.legit,   cp: { x: (A.legit.x + A.routerL.x) * 0.55, y: A.legit.y + 8 },   aura: "rgba(16,185,129,0.12)", stroke: "#86EFAC", w: 2.0 },
      { p0: A.dom,     cp: { x: (A.dom.x + A.routerL.x) * 0.50,   y: A.dom.y },         aura: isDomBot ? "rgba(239,68,68,0.16)" : "rgba(59,130,246,0.12)", stroke: isDomBot ? "#F87171" : "#93C5FD", w: isDomBot ? 2.6 : 1.9 },
      { p0: A.foreign, cp: { x: (A.foreign.x + A.routerL.x) * 0.55, y: A.foreign.y - 8 }, aura: isForeignAtk ? "rgba(239,68,68,0.18)" : "rgba(203,213,225,0.14)", stroke: isForeignAtk ? "#F87171" : "#CBD5E1", w: isForeignAtk ? 2.6 : 1.5 },
    ];

    for (const ln of lanes) {
      ctx.beginPath();
      ctx.moveTo(ln.p0.x, ln.p0.y);
      ctx.quadraticCurveTo(ln.cp.x, ln.cp.y, A.routerL.x, A.routerL.y);
      ctx.strokeStyle = ln.aura;
      ctx.lineWidth = ln.w + 8;
      ctx.stroke();

      ctx.beginPath();
      ctx.moveTo(ln.p0.x, ln.p0.y);
      ctx.quadraticCurveTo(ln.cp.x, ln.cp.y, A.routerL.x, A.routerL.y);
      ctx.strokeStyle = ln.stroke;
      ctx.lineWidth = ln.w;
      ctx.stroke();
    }

    // 10 Mbps 專線光帶＋流動速度虛線
    const linkGrad = ctx.createLinearGradient(A.routerR.x, A.routerR.y, A.webL.x, A.webL.y);
    if (congested) {
      linkGrad.addColorStop(0, "#F97316");
      linkGrad.addColorStop(1, "#DC2626");
    } else {
      linkGrad.addColorStop(0, "#0EA5E9");
      linkGrad.addColorStop(1, "#10B981");
    }

    ctx.beginPath();
    ctx.moveTo(A.routerR.x, A.routerR.y);
    ctx.lineTo(A.webL.x, A.webL.y);
    ctx.strokeStyle = congested ? "rgba(239, 68, 68, 0.20)" : "rgba(16, 185, 129, 0.14)";
    ctx.lineWidth = congested ? 15 : 10;
    ctx.stroke();

    ctx.beginPath();
    ctx.moveTo(A.routerR.x, A.routerR.y);
    ctx.lineTo(A.webL.x, A.webL.y);
    ctx.strokeStyle = linkGrad;
    ctx.lineWidth = congested ? 3.8 : 2.6;
    ctx.stroke();

    // 流動速度虛線覆蓋
    ctx.beginPath();
    ctx.moveTo(A.routerR.x, A.routerR.y);
    ctx.lineTo(A.webL.x, A.webL.y);
    ctx.strokeStyle = "rgba(255,255,255,0.65)";
    ctx.lineWidth = 1.4;
    ctx.setLineDash([6, 12]);
    ctx.lineDashOffset = -(nowMs / (congested ? 12 : 28)) % 18;
    ctx.stroke();
    ctx.setLineDash([]);

    // 路由器 <-> AI 大腦通道
    ctx.beginPath();
    ctx.moveTo(A.routerC.x, A.routerC.y + 73);
    ctx.lineTo(A.brainT.x, A.brainT.y);
    ctx.strokeStyle = "#60A5FA";
    ctx.lineWidth = 1.8;
    ctx.setLineDash([4, 5]);
    ctx.lineDashOffset = -(nowMs / 35) % 9;
    ctx.stroke();
    ctx.setLineDash([]);

    // 網站過載警戒擴散波
    if (sla < 65) {
      const waveT = (nowMs % 1400) / 1400;
      ctx.beginPath();
      ctx.roundRect(
        A.webC.x - 96 - waveT * 28,
        A.webC.y - 46 - waveT * 18,
        192 + waveT * 56,
        92 + waveT * 36,
        20
      );
      ctx.strokeStyle = `rgba(239, 68, 68, ${(0.52 * (1 - waveT)).toFixed(2)})`;
      ctx.lineWidth = 2.4;
      ctx.stroke();
    }

    // 電藍多層折射能量護盾
    if (hasShield) {
      const cx = A.routerC.x - 24;
      const cy = A.routerC.y;
      const rOuter = 74;
      const alpha = 0.72 + 0.16 * Math.sin(nowMs / 260) + shieldFlash * 0.25;

      ctx.save();
      // 外層柔和力場暈光
      ctx.beginPath();
      ctx.arc(cx, cy, rOuter, Math.PI * 0.63, Math.PI * 1.37);
      ctx.strokeStyle = `rgba(14, 165, 233, ${Math.min(0.42, alpha * 0.42).toFixed(2)})`;
      ctx.lineWidth = 16;
      ctx.lineCap = "round";
      ctx.stroke();

      // 主電藍力場弧
      ctx.beginPath();
      ctx.arc(cx, cy, rOuter, Math.PI * 0.63, Math.PI * 1.37);
      ctx.strokeStyle = `rgba(2, 132, 199, ${Math.min(1.0, alpha).toFixed(2)})`;
      ctx.lineWidth = 4.2;
      ctx.lineCap = "round";
      ctx.stroke();

      // 內層掃描亮白弧線
      const scanSpan = 0.22;
      const scanStart = Math.PI * 0.68 + ((nowMs / 1600) % 1) * (Math.PI * 0.64 - scanSpan);
      ctx.beginPath();
      ctx.arc(cx, cy, rOuter - 4, scanStart, scanStart + scanSpan);
      ctx.strokeStyle = "rgba(224, 242, 254, 0.95)";
      ctx.lineWidth = 2.2;
      ctx.lineCap = "round";
      ctx.stroke();
      ctx.restore();
    }
  }

  function drawCometParticle(p0, cp, p1, t, p) {
    const head = quadPt(p0, cp, p1, t);
    const tail = quadPt(p0, cp, p1, Math.max(0, t - p.tail));

    const grad = ctx.createLinearGradient(tail.x, tail.y, head.x, head.y);
    grad.addColorStop(0, "rgba(255,255,255,0)");
    grad.addColorStop(1, p.color);
    ctx.beginPath();
    ctx.moveTo(tail.x, tail.y);
    ctx.lineTo(head.x, head.y);
    ctx.strokeStyle = grad;
    ctx.lineWidth = p.kind === "syn" ? 2.3 : p.r * 1.35;
    ctx.lineCap = "round";
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(head.x, head.y, p.r * 1.7, 0, Math.PI * 2);
    ctx.fillStyle = p.glow;
    ctx.fill();

    ctx.beginPath();
    ctx.arc(head.x, head.y, p.r, 0, Math.PI * 2);
    ctx.fillStyle = p.color;
    ctx.fill();

    ctx.beginPath();
    ctx.arc(head.x, head.y, Math.max(1.2, p.r * 0.42), 0, Math.PI * 2);
    ctx.fillStyle = "#FFFFFF";
    ctx.fill();
  }

  let lastMs = performance.now();
  function tick(nowMs) {
    const dtSec = Math.min(0.05, (nowMs - lastMs) / 1000);
    lastMs = nowMs;
    shieldFlash = Math.max(0, shieldFlash - dtSec * 2.8);

    ctx.clearRect(0, 0, W, H);
    const A = getAnchors();

    drawPathsAndShield(A, nowMs);
    spawnParticles(dtSec);

    for (let i = particles.length - 1; i >= 0; i--) {
      const p = particles[i];
      p.t += p.speed * dtSec;

      if (p.stage === 0) {
        const p0 = p.lane === "legit" ? A.legit : (p.lane === "dom" ? A.dom : A.foreign);
        const p1 = A.routerL;
        const cp = {
          x: (p0.x + p1.x) * (p.lane === "dom" ? 0.50 : 0.55),
          y: p.lane === "legit" ? p0.y + 8 : (p.lane === "foreign" ? p0.y - 8 : p0.y),
        };

        if (p.dropAtShield && p.t >= 0.87) {
          const hit = quadPt(p0, cp, p1, 0.87);
          spawnShieldImpact(hit.x, hit.y, p.color);
          particles.splice(i, 1);
          continue;
        }

        if (p.t >= 1.0) {
          p.stage = 1;
          p.t = 0;
        } else {
          drawCometParticle(p0, cp, p1, p.t, p);
        }
      } else {
        if (p.t >= 1.0) {
          particles.splice(i, 1);
          continue;
        }
        const yOff = p.malicious ? Math.sin(p.t * 16) * 4.2 : 0;
        const p0 = { x: A.routerR.x, y: A.routerR.y + yOff };
        const p1 = { x: A.webL.x, y: A.webL.y + yOff };
        const cp = { x: (p0.x + p1.x) * 0.5, y: p0.y };
        drawCometParticle(p0, cp, p1, p.t, p);
      }
    }

    for (let i = ripples.length - 1; i >= 0; i--) {
      const rp = ripples[i];
      rp.r += dtSec * 68;
      rp.life -= dtSec * 3.0;
      if (rp.life <= 0) {
        ripples.splice(i, 1);
        continue;
      }
      ctx.beginPath();
      ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
      ctx.strokeStyle = rp.color;
      ctx.globalAlpha = Math.max(0, rp.life * 0.72);
      ctx.lineWidth = 2.0;
      ctx.stroke();
      ctx.globalAlpha = 1.0;
    }

    for (let i = sparks.length - 1; i >= 0; i--) {
      const s = sparks[i];
      s.x += s.vx;
      s.y += s.vy;
      s.vx *= 0.96;
      s.vy *= 0.96;
      s.life -= dtSec * 2.9;
      if (s.life <= 0) {
        sparks.splice(i, 1);
        continue;
      }
      ctx.beginPath();
      ctx.arc(s.x, s.y, s.r * s.life, 0, Math.PI * 2);
      ctx.fillStyle = s.color;
      ctx.globalAlpha = Math.max(0, s.life);
      ctx.fill();
      ctx.globalAlpha = 1.0;
    }

    for (let i = brainPulses.length - 1; i >= 0; i--) {
      const bp = brainPulses[i];
      bp.t += dtSec * 1.5;
      if (bp.t >= 1.0) {
        brainPulses.splice(i, 1);
        continue;
      }
      const y0 = A.routerC.y + 73;
      const y1 = A.brainT.y;
      const py = bp.dir > 0 ? y0 + (y1 - y0) * bp.t : y1 - (y1 - y0) * bp.t;
      ctx.beginPath();
      ctx.arc(A.routerC.x, py, 4.0, 0, Math.PI * 2);
      ctx.fillStyle = bp.color;
      ctx.fill();
      ctx.beginPath();
      ctx.arc(A.routerC.x, py, 1.7, 0, Math.PI * 2);
      ctx.fillStyle = "#FFFFFF";
      ctx.fill();
    }

    requestAnimationFrame(tick);
  }

  requestAnimationFrame(tick);
})();
</script>
</body>
</html>
"""


def build_live_topology_html(initial_snapshot: Dict[str, Any]) -> str:
    """
    產生精品亮色 SaaS 級雙層架構（向量 SVG 節點 ＋ 環形頻寬儀表 ＋ 60fps Canvas 流光粒子與電藍護盾）
    之即時封包粒子流拓撲。
    """
    init_json = json.dumps(initial_snapshot, ensure_ascii=False)
    return _TOPOLOGY_HTML_TEMPLATE.replace("__INITIAL_SNAPSHOT_JSON__", init_json)
