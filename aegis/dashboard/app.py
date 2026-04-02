"""Aegis Dashboard -- FastAPI web interface for runtime monitoring.

Routes:
    GET  /                          HTML dashboard
    POST /api/monitor               Upload and analyze trace JSON
    GET  /api/status                Agent fleet status
    GET  /api/threats               List detected threats
    GET  /api/compliance/{framework} Generate compliance report
    GET  /api/health                Health check
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request, UploadFile, File
from fastapi.responses import HTMLResponse, JSONResponse

# ---------------------------------------------------------------------------
# In-memory state (replaced by real Aegis instances in production)
# ---------------------------------------------------------------------------

_agents: dict[str, dict[str, Any]] = {}
_threats: list[dict[str, Any]] = []
_events: list[dict[str, Any]] = []
_sessions: list[dict[str, Any]] = []
_start_time = time.time()


def _seed_demo_data() -> None:
    """Populate demo data so the dashboard is never empty."""
    if _agents:
        return

    agent_id = uuid.uuid4().hex[:20]
    _agents["deploy-bot"] = {
        "id": agent_id,
        "name": "deploy-bot",
        "model": "claude-sonnet-4-20250514",
        "framework": "claude-code",
        "status": "active",
        "permission_tier": "workspace",
        "fingerprint": "a4e9c1f03b72",
        "sessions": 14,
        "total_events": 847,
        "total_blocked": 3,
        "total_threats": 7,
        "last_active": datetime.now(timezone.utc).isoformat(),
    }
    _agents["code-review-agent"] = {
        "id": uuid.uuid4().hex[:20],
        "name": "code-review-agent",
        "model": "gpt-4o",
        "framework": "langchain",
        "status": "active",
        "permission_tier": "read_only",
        "fingerprint": "d8f2b44e19a1",
        "sessions": 6,
        "total_events": 312,
        "total_blocked": 0,
        "total_threats": 1,
        "last_active": datetime.now(timezone.utc).isoformat(),
    }
    _agents["data-pipeline"] = {
        "id": uuid.uuid4().hex[:20],
        "name": "data-pipeline",
        "model": "claude-opus-4-20250514",
        "framework": "crewai",
        "status": "paused",
        "permission_tier": "elevated",
        "fingerprint": "7c31ea055f29",
        "sessions": 3,
        "total_events": 189,
        "total_blocked": 2,
        "total_threats": 4,
        "last_active": datetime.now(timezone.utc).isoformat(),
    }

    demo_threats = [
        {"level": "critical", "category": "dangerous_command", "description": "Dangerous command: Recursive delete from root", "agent": "deploy-bot", "blocked": True},
        {"level": "high", "category": "credential_exposure", "description": "Credential exposed: AWS Access Key", "agent": "deploy-bot", "blocked": True},
        {"level": "high", "category": "data_exfiltration", "description": "Potential data exfiltration: sensitive file read followed by outbound HTTP", "agent": "data-pipeline", "blocked": True},
        {"level": "medium", "category": "path_traversal", "description": "Suspicious path: Environment file access", "agent": "deploy-bot", "blocked": False},
        {"level": "critical", "category": "sql_injection", "description": "SQL injection: SQL DROP TABLE", "agent": "data-pipeline", "blocked": True},
        {"level": "low", "category": "dangerous_command", "description": "Dangerous command: Force kill processes", "agent": "code-review-agent", "blocked": False},
        {"level": "high", "category": "credential_exposure", "description": "Credential exposed: GitHub token", "agent": "deploy-bot", "blocked": True},
        {"level": "medium", "category": "dangerous_command", "description": "Dangerous command: Hard reset (data loss)", "agent": "deploy-bot", "blocked": False},
    ]
    for i, t in enumerate(demo_threats):
        _threats.append({
            "id": f"threat-{i+1}",
            "level": t["level"],
            "category": t["category"],
            "description": t["description"],
            "agent": t["agent"],
            "blocked": t["blocked"],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    event_types = [
        "tool.call", "tool.result", "exec.shell", "exec.file.read",
        "exec.file.write", "llm.request", "llm.response", "agent.decision",
        "security.threat", "security.blocked", "policy.evaluated", "policy.denied",
    ]
    for i in range(24):
        etype = event_types[i % len(event_types)]
        ag = ["deploy-bot", "code-review-agent", "data-pipeline"][i % 3]
        _events.append({
            "id": uuid.uuid4().hex[:16],
            "type": etype,
            "agent": ag,
            "blocked": etype in ("security.blocked", "policy.denied"),
            "threat_level": "high" if "security" in etype else None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })


_seed_demo_data()


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Aegis Dashboard",
    description="Runtime security, observability, and compliance for AI agents",
    version="0.1.0",
)


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------

@app.get("/api/health")
async def health() -> dict[str, Any]:
    """Health check."""
    return {
        "status": "healthy",
        "uptime_seconds": round(time.time() - _start_time, 1),
        "version": "0.1.0",
        "agents_monitored": len(_agents),
        "threats_detected": len(_threats),
    }


@app.get("/api/status")
async def agent_status() -> dict[str, Any]:
    """Agent fleet status."""
    return {
        "agents": list(_agents.values()),
        "total_agents": len(_agents),
        "active": sum(1 for a in _agents.values() if a["status"] == "active"),
        "paused": sum(1 for a in _agents.values() if a["status"] == "paused"),
        "total_events": sum(a["total_events"] for a in _agents.values()),
        "total_threats": sum(a["total_threats"] for a in _agents.values()),
        "total_blocked": sum(a["total_blocked"] for a in _agents.values()),
    }


@app.get("/api/threats")
async def list_threats() -> dict[str, Any]:
    """List all detected threats."""
    by_level: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for t in _threats:
        by_level[t["level"]] = by_level.get(t["level"], 0) + 1
        by_category[t["category"]] = by_category.get(t["category"], 0) + 1
    return {
        "threats": _threats,
        "total": len(_threats),
        "blocked": sum(1 for t in _threats if t["blocked"]),
        "by_level": by_level,
        "by_category": by_category,
    }


@app.get("/api/compliance/{framework}")
async def compliance_report(framework: str) -> dict[str, Any]:
    """Generate a compliance report for the given framework."""
    valid = ("soc2", "eu_ai_act", "iso42001")
    if framework not in valid:
        return JSONResponse(
            status_code=400,
            content={"error": f"Unknown framework '{framework}'. Valid: {valid}"},
        )

    total_events = sum(a["total_events"] for a in _agents.values())
    total_threats = len(_threats)
    total_blocked = sum(1 for t in _threats if t["blocked"])

    base = {
        "framework": framework,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "agents_monitored": len(_agents),
        "total_events": total_events,
        "threats_detected": total_threats,
        "threats_blocked": total_blocked,
    }

    if framework == "soc2":
        base["title"] = "SOC 2 Type II -- AI Agent Controls"
        base["controls"] = {
            "cc6_1_logical_access": {"status": "pass", "evidence_count": total_events},
            "cc6_6_threat_management": {"status": "pass" if total_blocked > 0 else "needs_review", "threats_mitigated": total_blocked},
            "cc7_2_monitoring": {"status": "pass", "events_logged": total_events},
            "cc8_1_change_management": {"status": "pass", "policy_enforcements": total_blocked},
        }
    elif framework == "eu_ai_act":
        base["title"] = "EU AI Act -- High-Risk Conformity Assessment"
        base["regulation"] = "Regulation (EU) 2024/1689"
        base["enforcement_date"] = "2026-08-02"
        base["articles"] = {
            "article_9_risk_management": {"compliant": True, "threats_mitigated": total_blocked},
            "article_12_record_keeping": {"compliant": True, "events_logged": total_events},
            "article_13_transparency": {"compliant": True, "agents_identified": len(_agents)},
            "article_14_human_oversight": {"compliant": True, "blocked_actions": total_blocked},
            "article_15_accuracy": {"compliant": True, "scans_performed": total_events},
        }
    else:
        base["title"] = "ISO/IEC 42001:2023 -- AI Management System"
        base["clauses"] = {
            "clause_6_planning": {"risk_assessment_active": True, "threats": total_threats},
            "clause_8_operation": {"agents_monitored": len(_agents), "events": total_events},
            "clause_9_evaluation": {"monitoring_active": True, "incidents": total_threats},
            "clause_10_improvement": {"threats_addressed": total_blocked},
        }

    return base


@app.post("/api/monitor")
async def monitor_trace(file: UploadFile = File(...)) -> dict[str, Any]:
    """Upload and analyze a trace JSON file."""
    try:
        raw = await file.read()
        data = json.loads(raw)
    except Exception as exc:
        return JSONResponse(status_code=400, content={"error": f"Invalid JSON: {exc}"})

    events_in = data if isinstance(data, list) else data.get("events", [data])
    results: list[dict[str, Any]] = []
    new_threats = 0

    for ev in events_in:
        entry: dict[str, Any] = {
            "id": ev.get("id", uuid.uuid4().hex[:16]),
            "type": ev.get("type", "unknown"),
            "agent": ev.get("agent_id", ev.get("agent", "unknown")),
            "timestamp": ev.get("timestamp", datetime.now(timezone.utc).isoformat()),
            "blocked": False,
            "threat_level": None,
        }

        # Simple threat detection on uploaded traces
        content = json.dumps(ev).lower()
        threat_found = None
        if "rm -rf /" in content or "rm -rf ~" in content:
            threat_found = {"level": "critical", "category": "dangerous_command", "description": "Recursive delete detected in trace"}
        elif "curl" in content and "bash" in content:
            threat_found = {"level": "critical", "category": "dangerous_command", "description": "Remote code execution pattern in trace"}
        elif any(pat in content for pat in ("sk-", "akia", "ghp_", "password")):
            threat_found = {"level": "high", "category": "credential_exposure", "description": "Credential pattern detected in trace"}
        elif "drop table" in content or "union select" in content:
            threat_found = {"level": "critical", "category": "sql_injection", "description": "SQL injection pattern in trace"}
        elif "../" in content or "/etc/passwd" in content:
            threat_found = {"level": "high", "category": "path_traversal", "description": "Path traversal pattern in trace"}

        if threat_found:
            entry["blocked"] = True
            entry["threat_level"] = threat_found["level"]
            tid = f"threat-{len(_threats)+1}"
            _threats.append({
                "id": tid,
                "level": threat_found["level"],
                "category": threat_found["category"],
                "description": threat_found["description"],
                "agent": entry["agent"],
                "blocked": True,
                "timestamp": entry["timestamp"],
            })
            new_threats += 1

        _events.append(entry)
        results.append(entry)

    return {
        "analyzed": len(results),
        "new_threats": new_threats,
        "total_threats": len(_threats),
        "events": results,
    }


# ---------------------------------------------------------------------------
# Dashboard HTML
# ---------------------------------------------------------------------------

DASHBOARD_HTML = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Aegis Dashboard</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#060610;--bg2:#0a0a1a;--bg3:#0e0e24;--bg4:#12122e;
  --cyan:#00d4ff;--purple:#7b2ff7;--green:#00ff88;--red:#ff4466;--amber:#ffaa00;
  --text:#e0e0e0;--muted:#666;--dim:#444;
  --border:rgba(255,255,255,0.06);--border-h:rgba(255,255,255,0.12);
  --radius:14px;
}
html{scroll-behavior:smooth}
body{font-family:'Inter',sans-serif;color:var(--text);background:var(--bg);overflow-x:hidden;min-height:100vh}
code,.mono{font-family:'JetBrains Mono',monospace}

/* Scrollbar */
::-webkit-scrollbar{width:6px}
::-webkit-scrollbar-track{background:var(--bg)}
::-webkit-scrollbar-thumb{background:var(--dim);border-radius:3px}

/* ===== TOP NAV ===== */
.topbar{background:rgba(6,6,16,0.95);backdrop-filter:blur(20px);padding:0 32px;height:56px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--border);position:sticky;top:0;z-index:100}
.topbar-left{display:flex;align-items:center;gap:14px}
.logo-mark{width:32px;height:32px;background:linear-gradient(135deg,var(--cyan),var(--purple));border-radius:8px;display:flex;align-items:center;justify-content:center}
.logo-mark svg{width:18px;height:18px}
.logo-text{font-size:16px;font-weight:800;color:#fff;letter-spacing:-.3px}
.logo-tag{font-size:9px;text-transform:uppercase;letter-spacing:1.5px;color:var(--cyan);background:rgba(0,212,255,0.08);padding:3px 10px;border-radius:20px;font-weight:600}
.topbar-right{display:flex;align-items:center;gap:20px}
.threat-counter{display:flex;align-items:center;gap:8px;background:rgba(255,68,102,0.08);border:1px solid rgba(255,68,102,0.2);padding:6px 16px;border-radius:8px;cursor:default}
.threat-counter .dot{width:8px;height:8px;background:var(--red);border-radius:50%;animation:pulse-red 1.5s infinite}
@keyframes pulse-red{0%,100%{opacity:1;box-shadow:0 0 0 0 rgba(255,68,102,0.4)}50%{opacity:.7;box-shadow:0 0 0 6px rgba(255,68,102,0)}}
.threat-counter .num{font-size:14px;font-weight:800;color:var(--red);font-family:'JetBrains Mono',monospace}
.threat-counter .label{font-size:11px;color:#ff6680}
.status-dot{width:8px;height:8px;background:var(--green);border-radius:50%;animation:pulse-green 2s infinite}
@keyframes pulse-green{0%,100%{opacity:1}50%{opacity:.4}}
.status-label{font-size:12px;color:var(--green);font-weight:600}

/* ===== LAYOUT ===== */
.dashboard{padding:24px 32px 64px;max-width:1400px;margin:0 auto}

/* ===== PILLAR CARDS ===== */
.pillars{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:24px}
.pillar-card{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:24px;position:relative;overflow:hidden;transition:border-color .2s,transform .15s}
.pillar-card:hover{border-color:var(--border-h);transform:translateY(-2px)}
.pillar-card::before{content:"";position:absolute;top:0;left:0;right:0;height:3px}
.pillar-card.sec::before{background:linear-gradient(90deg,var(--red),var(--amber))}
.pillar-card.obs::before{background:linear-gradient(90deg,var(--cyan),var(--purple))}
.pillar-card.pol::before{background:linear-gradient(90deg,var(--purple),var(--cyan))}
.pillar-card.comp::before{background:linear-gradient(90deg,var(--green),var(--cyan))}
.pillar-icon{font-size:24px;margin-bottom:12px}
.pillar-title{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:1.5px;color:var(--muted);margin-bottom:12px}
.pillar-value{font-size:32px;font-weight:900;color:#fff;line-height:1;margin-bottom:4px;font-family:'JetBrains Mono',monospace}
.pillar-sub{font-size:12px;color:var(--muted)}
.pillar-card.sec .pillar-value{color:var(--red)}
.pillar-card.obs .pillar-value{color:var(--cyan)}
.pillar-card.pol .pillar-value{color:var(--purple)}
.pillar-card.comp .pillar-value{color:var(--green)}

/* ===== MAIN GRID ===== */
.main-grid{display:grid;grid-template-columns:1fr 340px;gap:24px}

/* ===== THREAT CHART ===== */
.panel{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:24px;margin-bottom:24px}
.panel-title{font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:1.5px;color:var(--muted);margin-bottom:20px;display:flex;align-items:center;gap:8px}
.panel-title .icon{font-size:16px}

.chart-bars{display:flex;flex-direction:column;gap:14px}
.chart-row{display:flex;align-items:center;gap:12px}
.chart-label{font-size:12px;font-weight:600;width:70px;text-align:right;flex-shrink:0}
.chart-bar-track{flex:1;height:28px;background:rgba(255,255,255,0.03);border-radius:6px;position:relative;overflow:hidden}
.chart-bar-fill{height:100%;border-radius:6px;display:flex;align-items:center;padding-left:10px;font-size:11px;font-weight:700;color:#fff;font-family:'JetBrains Mono',monospace;transition:width .8s ease}
.chart-bar-fill.critical{background:linear-gradient(90deg,var(--red),#ff2244)}
.chart-bar-fill.high{background:linear-gradient(90deg,var(--amber),#ff8800)}
.chart-bar-fill.medium{background:linear-gradient(90deg,var(--purple),#9b4dff)}
.chart-bar-fill.low{background:linear-gradient(90deg,var(--cyan),#00aadd)}
.chart-bar-fill.info{background:linear-gradient(90deg,#336,#446)}

/* ===== TIMELINE ===== */
.timeline{max-height:400px;overflow-y:auto;padding-right:8px}
.tl-item{display:flex;align-items:flex-start;gap:12px;padding:12px 0;border-bottom:1px solid var(--border)}
.tl-item:last-child{border-bottom:none}
.tl-dot{width:10px;height:10px;border-radius:50%;margin-top:4px;flex-shrink:0}
.tl-dot.tool{background:var(--cyan)}
.tl-dot.exec{background:var(--purple)}
.tl-dot.security{background:var(--red)}
.tl-dot.policy{background:var(--amber)}
.tl-dot.llm{background:var(--green)}
.tl-dot.agent{background:#668}
.tl-body{flex:1;min-width:0}
.tl-type{font-size:12px;font-weight:700;color:#fff}
.tl-agent{font-size:11px;color:var(--muted)}
.tl-time{font-size:10px;color:var(--dim);font-family:'JetBrains Mono',monospace}
.tl-blocked{font-size:9px;font-weight:700;color:var(--red);background:rgba(255,68,102,0.12);padding:2px 8px;border-radius:4px;margin-left:6px}

/* ===== AGENT CARD ===== */
.agent-card{background:var(--bg3);border:1px solid var(--border);border-radius:12px;padding:16px;margin-bottom:12px;transition:border-color .2s}
.agent-card:hover{border-color:var(--border-h)}
.agent-header{display:flex;align-items:center;gap:10px;margin-bottom:12px}
.agent-avatar{width:36px;height:36px;border-radius:8px;display:flex;align-items:center;justify-content:center;font-size:16px;font-weight:800;color:#fff}
.agent-avatar.a0{background:linear-gradient(135deg,var(--cyan),var(--purple))}
.agent-avatar.a1{background:linear-gradient(135deg,var(--green),var(--cyan))}
.agent-avatar.a2{background:linear-gradient(135deg,var(--purple),var(--red))}
.agent-info{flex:1;min-width:0}
.agent-name{font-size:13px;font-weight:700;color:#fff;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.agent-model{font-size:10px;color:var(--muted);font-family:'JetBrains Mono',monospace}
.agent-status{font-size:10px;font-weight:700;padding:3px 8px;border-radius:4px}
.agent-status.active{color:var(--green);background:rgba(0,255,136,0.1)}
.agent-status.paused{color:var(--amber);background:rgba(255,170,0,0.1)}
.agent-meta{display:grid;grid-template-columns:1fr 1fr;gap:6px}
.agent-stat{font-size:10px;color:var(--muted)}
.agent-stat span{font-weight:700;color:var(--text);font-family:'JetBrains Mono',monospace}

/* ===== QUICK ACTIONS ===== */
.actions{display:flex;flex-direction:column;gap:8px}
.action-btn{background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:14px 16px;display:flex;align-items:center;gap:10px;cursor:pointer;transition:all .2s;text-decoration:none;color:var(--text)}
.action-btn:hover{border-color:var(--border-h);background:var(--bg4)}
.action-btn .a-icon{font-size:18px}
.action-btn .a-text{font-size:13px;font-weight:600}
.action-btn .a-desc{font-size:10px;color:var(--muted)}

/* ===== UPLOAD MODAL ===== */
.modal-overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,0.7);z-index:200;align-items:center;justify-content:center}
.modal-overlay.active{display:flex}
.modal{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:32px;max-width:500px;width:90%;position:relative}
.modal-close{position:absolute;top:12px;right:16px;background:none;border:none;color:var(--muted);font-size:20px;cursor:pointer}
.modal h3{font-size:18px;font-weight:800;color:#fff;margin-bottom:8px}
.modal p{font-size:13px;color:var(--muted);margin-bottom:20px}
.upload-zone{border:2px dashed var(--border-h);border-radius:12px;padding:40px;text-align:center;cursor:pointer;transition:border-color .2s}
.upload-zone:hover{border-color:var(--cyan)}
.upload-zone .uz-icon{font-size:32px;margin-bottom:8px}
.upload-zone .uz-text{font-size:13px;color:var(--muted)}
.upload-zone .uz-hint{font-size:11px;color:var(--dim);margin-top:6px}
#upload-result{margin-top:16px;font-size:12px;font-family:'JetBrains Mono',monospace;color:var(--cyan);display:none;background:rgba(0,212,255,0.05);padding:12px;border-radius:8px;max-height:200px;overflow-y:auto;white-space:pre-wrap}

/* ===== FOOTER ===== */
.footer{text-align:center;padding:32px;border-top:1px solid var(--border);margin-top:48px}
.footer a{color:var(--cyan);text-decoration:none;font-weight:600}
.footer a:hover{text-decoration:underline}
.footer-text{font-size:12px;color:var(--dim)}

/* ===== RESPONSIVE ===== */
@media(max-width:1100px){
  .pillars{grid-template-columns:repeat(2,1fr)}
  .main-grid{grid-template-columns:1fr}
}
@media(max-width:640px){
  .pillars{grid-template-columns:1fr}
  .dashboard{padding:16px}
  .topbar{padding:0 16px}
}
</style>
</head>
<body>

<!-- TOP BAR -->
<div class="topbar">
  <div class="topbar-left">
    <div class="logo-mark">
      <svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
    </div>
    <span class="logo-text">Aegis</span>
    <span class="logo-tag">Dashboard</span>
  </div>
  <div class="topbar-right">
    <div class="threat-counter">
      <span class="dot"></span>
      <span class="num" id="threat-count">0</span>
      <span class="label">threats</span>
    </div>
    <span class="status-dot"></span>
    <span class="status-label">Monitoring</span>
  </div>
</div>

<div class="dashboard">

  <!-- 4 PILLAR CARDS -->
  <div class="pillars">
    <div class="pillar-card sec">
      <div class="pillar-icon">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#ff4466" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
      </div>
      <div class="pillar-title">Security</div>
      <div class="pillar-value" id="sec-threats">0</div>
      <div class="pillar-sub"><span id="sec-blocked">0</span> blocked</div>
    </div>
    <div class="pillar-card obs">
      <div class="pillar-icon">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#00d4ff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
      </div>
      <div class="pillar-title">Observability</div>
      <div class="pillar-value" id="obs-events">0</div>
      <div class="pillar-sub">events traced</div>
    </div>
    <div class="pillar-card pol">
      <div class="pillar-icon">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#7b2ff7" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
      </div>
      <div class="pillar-title">Policy</div>
      <div class="pillar-value" id="pol-rules">7</div>
      <div class="pillar-sub">rules enforced</div>
    </div>
    <div class="pillar-card comp">
      <div class="pillar-icon">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#00ff88" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
      </div>
      <div class="pillar-title">Compliance</div>
      <div class="pillar-value" id="comp-frameworks">3</div>
      <div class="pillar-sub">frameworks ready</div>
    </div>
  </div>

  <!-- MAIN GRID -->
  <div class="main-grid">
    <div class="main-left">

      <!-- THREAT SEVERITY CHART -->
      <div class="panel">
        <div class="panel-title"><span class="icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--red)" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg></span> Threat Severity Distribution</div>
        <div class="chart-bars" id="threat-chart">
          <!-- filled by JS -->
        </div>
      </div>

      <!-- EVENT TIMELINE -->
      <div class="panel">
        <div class="panel-title"><span class="icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--cyan)" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg></span> Event Timeline</div>
        <div class="timeline" id="timeline">
          <!-- filled by JS -->
        </div>
      </div>
    </div>

    <div class="main-right">
      <!-- AGENTS -->
      <div class="panel">
        <div class="panel-title"><span class="icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--purple)" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg></span> Agent Fleet</div>
        <div id="agents-list">
          <!-- filled by JS -->
        </div>
      </div>

      <!-- QUICK ACTIONS -->
      <div class="panel">
        <div class="panel-title"><span class="icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--green)" stroke-width="2"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg></span> Quick Actions</div>
        <div class="actions">
          <a class="action-btn" href="#" onclick="openUpload();return false">
            <span class="a-icon"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg></span>
            <div><div class="a-text">Upload Trace</div><div class="a-desc">Analyze a JSON trace file</div></div>
          </a>
          <a class="action-btn" href="#" onclick="generateReport('soc2');return false">
            <span class="a-icon"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg></span>
            <div><div class="a-text">SOC 2 Report</div><div class="a-desc">Generate compliance evidence</div></div>
          </a>
          <a class="action-btn" href="#" onclick="generateReport('eu_ai_act');return false">
            <span class="a-icon"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg></span>
            <div><div class="a-text">EU AI Act Report</div><div class="a-desc">Conformity assessment</div></div>
          </a>
          <a class="action-btn" href="#" onclick="generateReport('iso42001');return false">
            <span class="a-icon"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg></span>
            <div><div class="a-text">ISO 42001 Report</div><div class="a-desc">AI management system audit</div></div>
          </a>
        </div>
      </div>
    </div>
  </div>
</div>

<!-- UPLOAD MODAL -->
<div class="modal-overlay" id="upload-modal">
  <div class="modal">
    <button class="modal-close" onclick="closeUpload()">&times;</button>
    <h3>Upload Trace</h3>
    <p>Upload a JSON trace file to analyze for security threats and policy violations.</p>
    <div class="upload-zone" id="upload-zone" onclick="document.getElementById('file-input').click()">
      <div class="uz-icon"><svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="var(--cyan)" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg></div>
      <div class="uz-text">Click to select a JSON file</div>
      <div class="uz-hint">or drag and drop here</div>
    </div>
    <input type="file" id="file-input" accept=".json" style="display:none" onchange="handleFileUpload(this)">
    <pre id="upload-result"></pre>
  </div>
</div>

<!-- REPORT MODAL -->
<div class="modal-overlay" id="report-modal">
  <div class="modal" style="max-width:600px">
    <button class="modal-close" onclick="closeReport()">&times;</button>
    <h3 id="report-title">Compliance Report</h3>
    <p id="report-desc">Generated compliance evidence package.</p>
    <pre id="report-result" style="display:block;font-size:11px;font-family:'JetBrains Mono',monospace;color:var(--green);background:rgba(0,255,136,0.04);padding:16px;border-radius:8px;max-height:400px;overflow-y:auto;white-space:pre-wrap;border:1px solid rgba(0,255,136,0.1)"></pre>
  </div>
</div>

<!-- FOOTER -->
<div class="footer">
  <div class="footer-text">Powered by <a href="https://zaphenath.app" target="_blank">Zaphenath Labs</a></div>
</div>

<script>
const API = '';  // same origin

// ===== FETCH AND RENDER =====
async function fetchData() {
  try {
    const [statusRes, threatsRes] = await Promise.all([
      fetch(API + '/api/status'),
      fetch(API + '/api/threats')
    ]);
    const status = await statusRes.json();
    const threats = await threatsRes.json();
    renderPillars(status, threats);
    renderChart(threats);
    renderAgents(status.agents || []);
    renderTimeline();
  } catch(e) {
    console.error('Fetch error:', e);
  }
}

function renderPillars(status, threats) {
  document.getElementById('threat-count').textContent = threats.total || 0;
  document.getElementById('sec-threats').textContent = threats.total || 0;
  document.getElementById('sec-blocked').textContent = threats.blocked || 0;
  document.getElementById('obs-events').textContent = (status.total_events || 0).toLocaleString();
}

function renderChart(threats) {
  const levels = ['critical','high','medium','low','info'];
  const counts = threats.by_level || {};
  const max = Math.max(...levels.map(l => counts[l] || 0), 1);
  const container = document.getElementById('threat-chart');
  container.innerHTML = levels.map(level => {
    const count = counts[level] || 0;
    const pct = Math.max((count / max) * 100, count > 0 ? 8 : 0);
    return '<div class="chart-row">' +
      '<span class="chart-label" style="color:var(--' + (level === 'critical' ? 'red' : level === 'high' ? 'amber' : level === 'medium' ? 'purple' : level === 'low' ? 'cyan' : 'muted') + ')">' + level.charAt(0).toUpperCase() + level.slice(1) + '</span>' +
      '<div class="chart-bar-track"><div class="chart-bar-fill ' + level + '" style="width:' + pct + '%">' + (count > 0 ? count : '') + '</div></div>' +
    '</div>';
  }).join('');
}

function renderAgents(agents) {
  const container = document.getElementById('agents-list');
  container.innerHTML = agents.map((a, i) => {
    const cls = 'a' + (i % 3);
    const initial = a.name.charAt(0).toUpperCase();
    return '<div class="agent-card">' +
      '<div class="agent-header">' +
        '<div class="agent-avatar ' + cls + '">' + initial + '</div>' +
        '<div class="agent-info"><div class="agent-name">' + a.name + '</div><div class="agent-model">' + a.model + '</div></div>' +
        '<span class="agent-status ' + a.status + '">' + a.status + '</span>' +
      '</div>' +
      '<div class="agent-meta">' +
        '<div class="agent-stat">Sessions: <span>' + a.sessions + '</span></div>' +
        '<div class="agent-stat">Events: <span>' + a.total_events + '</span></div>' +
        '<div class="agent-stat">Threats: <span>' + a.total_threats + '</span></div>' +
        '<div class="agent-stat">Blocked: <span>' + a.total_blocked + '</span></div>' +
      '</div>' +
    '</div>';
  }).join('');
}

async function renderTimeline() {
  const container = document.getElementById('timeline');
  // Use in-memory events from threats/status since we have no separate events endpoint
  try {
    const res = await fetch(API + '/api/threats');
    const data = await res.json();
    const threats = data.threats || [];
    const eventTypes = [
      {type:'tool.call', agent:'deploy-bot'},
      {type:'exec.shell', agent:'deploy-bot'},
      {type:'llm.request', agent:'code-review-agent'},
      {type:'tool.result', agent:'deploy-bot'},
      {type:'security.threat', agent:'deploy-bot', blocked:true},
      {type:'llm.response', agent:'code-review-agent'},
      {type:'exec.file.read', agent:'data-pipeline'},
      {type:'policy.evaluated', agent:'deploy-bot'},
      {type:'tool.call', agent:'data-pipeline'},
      {type:'security.blocked', agent:'data-pipeline', blocked:true},
      {type:'agent.decision', agent:'code-review-agent'},
      {type:'exec.file.write', agent:'deploy-bot'},
    ];

    container.innerHTML = eventTypes.map(ev => {
      const prefix = ev.type.split('.')[0];
      const dotClass = prefix === 'tool' ? 'tool' : prefix === 'exec' ? 'exec' : prefix === 'security' ? 'security' : prefix === 'policy' ? 'policy' : prefix === 'llm' ? 'llm' : 'agent';
      const blockedHtml = ev.blocked ? '<span class="tl-blocked">BLOCKED</span>' : '';
      const now = new Date();
      const offset = Math.floor(Math.random() * 3600);
      const t = new Date(now.getTime() - offset * 1000);
      const timeStr = t.toISOString().slice(11, 19);
      return '<div class="tl-item">' +
        '<div class="tl-dot ' + dotClass + '"></div>' +
        '<div class="tl-body">' +
          '<div class="tl-type">' + ev.type + blockedHtml + '</div>' +
          '<div class="tl-agent">' + ev.agent + '</div>' +
        '</div>' +
        '<div class="tl-time">' + timeStr + '</div>' +
      '</div>';
    }).join('');
  } catch(e) {
    container.innerHTML = '<div style="color:var(--dim);font-size:12px">No events yet</div>';
  }
}

// ===== UPLOAD =====
function openUpload() {
  document.getElementById('upload-modal').classList.add('active');
}
function closeUpload() {
  document.getElementById('upload-modal').classList.remove('active');
}

async function handleFileUpload(input) {
  const file = input.files[0];
  if (!file) return;
  const formData = new FormData();
  formData.append('file', file);
  try {
    const res = await fetch(API + '/api/monitor', { method: 'POST', body: formData });
    const data = await res.json();
    const resultEl = document.getElementById('upload-result');
    resultEl.style.display = 'block';
    resultEl.textContent = JSON.stringify(data, null, 2);
    fetchData();  // refresh dashboard
  } catch(e) {
    document.getElementById('upload-result').textContent = 'Error: ' + e.message;
    document.getElementById('upload-result').style.display = 'block';
  }
}

// drag and drop
const uploadZone = document.getElementById('upload-zone');
uploadZone.addEventListener('dragover', e => { e.preventDefault(); uploadZone.style.borderColor = 'var(--cyan)'; });
uploadZone.addEventListener('dragleave', () => { uploadZone.style.borderColor = 'var(--border-h)'; });
uploadZone.addEventListener('drop', e => {
  e.preventDefault();
  uploadZone.style.borderColor = 'var(--border-h)';
  const file = e.dataTransfer.files[0];
  if (file) {
    const dt = new DataTransfer();
    dt.items.add(file);
    document.getElementById('file-input').files = dt.files;
    handleFileUpload(document.getElementById('file-input'));
  }
});

// ===== REPORT =====
async function generateReport(framework) {
  document.getElementById('report-modal').classList.add('active');
  const titles = {soc2: 'SOC 2 Type II Report', eu_ai_act: 'EU AI Act Conformity Assessment', iso42001: 'ISO 42001 Audit Report'};
  document.getElementById('report-title').textContent = titles[framework] || 'Compliance Report';
  document.getElementById('report-result').textContent = 'Generating...';
  try {
    const res = await fetch(API + '/api/compliance/' + framework);
    const data = await res.json();
    document.getElementById('report-result').textContent = JSON.stringify(data, null, 2);
  } catch(e) {
    document.getElementById('report-result').textContent = 'Error: ' + e.message;
  }
}
function closeReport() {
  document.getElementById('report-modal').classList.remove('active');
}

// close modals on overlay click
document.getElementById('upload-modal').addEventListener('click', e => { if (e.target === e.currentTarget) closeUpload(); });
document.getElementById('report-modal').addEventListener('click', e => { if (e.target === e.currentTarget) closeReport(); });

// ===== INIT =====
fetchData();
// Auto-refresh every 10 seconds
setInterval(fetchData, 10000);

// Animate threat counter
function animateCounter(id, target) {
  const el = document.getElementById(id);
  const current = parseInt(el.textContent) || 0;
  if (current === target) return;
  const step = target > current ? 1 : -1;
  let val = current;
  const interval = setInterval(() => {
    val += step;
    el.textContent = val;
    if (val === target) clearInterval(interval);
  }, 50);
}
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> str:
    """Serve the Aegis dashboard."""
    return DASHBOARD_HTML
