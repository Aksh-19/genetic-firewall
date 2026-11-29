import html
from typing import Any, Dict, List

import plotly.graph_objects as go


def get_cyber_css() -> str:
    """Returns custom CSS for a smooth, zero-flicker dark cyber-command HUD."""
    return """
    <style>
        .stApp {
            background: radial-gradient(
                circle at 15% 15%, #131c38 0%, #070b14 55%, #04060c 100%
            );
            color: #e2e8f0;
            font-family: 'Space Grotesk', -apple-system, BlinkMacSystemFont, sans-serif;
        }

        /* Prevent Streamlit's stale-rerun gray-out / opacity blink */
        [data-stale="true"],
        .stElementContainer,
        [data-testid="stVerticalBlock"],
        [data-testid="stPlotlyChart"],
        .js-plotly-plot {
            opacity: 1 !important;
            transition: none !important;
        }

        [data-testid="stSkeleton"] {
            display: none !important;
        }

        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, #0b1122 0%, #070a14 100%);
            border-right: 1px solid rgba(0, 245, 212, 0.2);
        }

        .cyber-banner {
            background: linear-gradient(
                90deg,
                rgba(0, 245, 212, 0.12) 0%,
                rgba(123, 97, 255, 0.14) 50%,
                rgba(255, 42, 133, 0.12) 100%
            );
            border: 1px solid rgba(0, 245, 212, 0.38);
            border-radius: 16px;
            padding: 16px 22px;
            margin-bottom: 14px;
            box-shadow: 0 0 24px rgba(0, 245, 212, 0.12);
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
        }

        .cyber-title {
            font-size: 1.65rem;
            font-weight: 700;
            background: linear-gradient(90deg, #00f5d4, #00bbf9, #ff4ecd);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            letter-spacing: 0.5px;
            margin: 0;
        }

        .cyber-subtitle {
            color: #94a3b8;
            font-size: 0.9rem;
            margin-top: 4px;
        }

        .status-pill {
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-weight: 700;
            font-size: 0.85rem;
            padding: 8px 16px;
            border-radius: 999px;
            letter-spacing: 0.8px;
            text-transform: uppercase;
        }

        .pill-normal {
            background: rgba(0, 245, 212, 0.15);
            color: #00f5d4;
            border: 1px solid #00f5d4;
            box-shadow: 0 0 14px rgba(0, 245, 212, 0.35);
        }

        .pill-attack {
            background: rgba(255, 42, 133, 0.24);
            color: #ff4d94;
            border: 1px solid #ff2a85;
            box-shadow: 0 0 18px rgba(255, 42, 133, 0.65);
        }

        .pill-paused {
            background: rgba(255, 183, 3, 0.16);
            color: #ffb703;
            border: 1px solid rgba(255, 183, 3, 0.55);
        }

        .pill-idle {
            background: rgba(148, 163, 184, 0.15);
            color: #cbd5e1;
            border: 1px solid rgba(148, 163, 184, 0.4);
        }

        .kpi-grid {
            display: grid;
            grid-template-columns: repeat(6, minmax(0, 1fr));
            gap: 12px;
            margin-bottom: 14px;
        }

        @media (max-width: 1100px) {
            .kpi-grid {
                grid-template-columns: repeat(3, minmax(0, 1fr));
            }
        }

        .kpi-card {
            background: rgba(15, 23, 42, 0.78);
            border: 1px solid rgba(123, 97, 255, 0.32);
            border-radius: 14px;
            padding: 13px 15px;
            box-shadow: 0 6px 18px rgba(0, 0, 0, 0.35);
        }

        .kpi-label {
            font-size: 0.74rem;
            text-transform: uppercase;
            letter-spacing: 0.9px;
            color: #94a3b8;
        }

        .kpi-value {
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 1.5rem;
            font-weight: 700;
            margin-top: 4px;
        }

        .kpi-sub {
            font-size: 0.76rem;
            color: #64748b;
            margin-top: 2px;
        }

        .shield-strip {
            background: rgba(15, 23, 42, 0.74);
            border: 1px solid rgba(0, 245, 212, 0.25);
            border-radius: 14px;
            padding: 12px 18px;
            margin-bottom: 14px;
            display: grid;
            grid-template-columns: 220px 1fr;
            gap: 18px;
            align-items: center;
        }

        .outcome-bars {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 12px;
        }

        .outcome-item {
            background: rgba(9, 14, 28, 0.72);
            border-radius: 10px;
            padding: 8px 12px;
            border: 1px solid rgba(148, 163, 184, 0.16);
        }

        .outcome-bar-bg {
            height: 6px;
            border-radius: 999px;
            background: rgba(148, 163, 184, 0.16);
            margin-top: 6px;
            overflow: hidden;
        }

        .outcome-bar-fill {
            height: 100%;
            border-radius: 999px;
        }

        .cyber-table-wrap {
            background: rgba(10, 15, 30, 0.85);
            border: 1px solid rgba(0, 245, 212, 0.24);
            border-radius: 12px;
            overflow: hidden;
            margin-bottom: 10px;
        }

        .cyber-table {
            width: 100%;
            border-collapse: collapse;
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 0.86rem;
        }

        .cyber-table th {
            background: rgba(15, 23, 42, 0.95);
            color: #94a3b8;
            text-align: left;
            padding: 10px 14px;
            font-size: 0.76rem;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            border-bottom: 1px solid rgba(148, 163, 184, 0.2);
        }

        .cyber-table td {
            padding: 9px 14px;
            border-bottom: 1px solid rgba(148, 163, 184, 0.08);
            color: #e2e8f0;
        }

        .cyber-table tr:last-child td {
            border-bottom: none;
        }

        .badge {
            display: inline-block;
            padding: 2px 9px;
            border-radius: 999px;
            font-size: 0.76rem;
            font-weight: 700;
        }

        .badge-drop {
            background: rgba(255, 42, 133, 0.2);
            color: #ff4d94;
            border: 1px solid rgba(255, 42, 133, 0.55);
        }

        .badge-allow {
            background: rgba(0, 245, 212, 0.16);
            color: #00f5d4;
            border: 1px solid rgba(0, 245, 212, 0.5);
        }

        .badge-safe {
            background: rgba(255, 183, 3, 0.18);
            color: #ffb703;
            border: 1px solid rgba(255, 183, 3, 0.55);
        }

        .neon-cyan { color: #00f5d4; }
        .neon-pink { color: #ff4d94; }
        .neon-blue { color: #00bbf9; }
        .neon-amber { color: #ffb703; }
        .neon-violet { color: #a78bfa; }

        .stTabs [data-baseweb="tab-list"] {
            gap: 8px;
        }

        .stTabs [data-baseweb="tab"] {
            background: rgba(15, 23, 42, 0.65);
            border-radius: 8px;
            border: 1px solid rgba(148, 163, 184, 0.2);
            padding: 8px 16px;
        }

        .stTabs [aria-selected="true"] {
            border-color: #00f5d4 !important;
            color: #00f5d4 !important;
            box-shadow: 0 0 12px rgba(0, 245, 212, 0.22);
        }
    </style>
    """


def render_banner_and_kpis_html(snap: Dict[str, Any]) -> str:
    """Renders the cyber banner, 6 KPI cards, and SVG accuracy strip in one DOM block."""
    running = bool(snap.get("running", False))
    has_started = bool(snap.get("has_started", False))
    phase = str(snap.get("traffic_phase", "IDLE"))
    proxy_port = snap.get("proxy_port")
    server_port = snap.get("server_port")

    if running:
        if phase == "NORMAL":
            pill_cls, pill_text = "pill-normal", "🟢 SHIELD NOMINAL"
        else:
            pill_cls, pill_text = "pill-attack", f"🚨 THREAT: {html.escape(phase)}"
    elif has_started:
        pill_cls, pill_text = "pill-paused", f"⏸ PAUSED ({html.escape(phase)})"
    else:
        pill_cls, pill_text = "pill-idle", "⚪ STANDBY"

    if proxy_port and server_port:
        port_info = f"Proxy 127.0.0.1:{proxy_port} -> Server 127.0.0.1:{server_port}"
    elif has_started and not running:
        port_info = "Paused (evolved state preserved — press Resume to continue)"
    else:
        port_info = "Observe / In-Process Mode"

    buf = snap.get("buffer_stats", {})
    proxy = snap.get("proxy_stats", {})
    server = snap.get("server_stats", {})
    applier = snap.get("applier_stats", {})
    hp = snap.get("hyperparams", {})
    eval_stats = snap.get("eval_stats", {})

    cards = [
        (
            "Generation",
            f"#{snap.get('generation', 0)}",
            f"Pop {hp.get('population_size', 50)} | {hp.get('rules_count', 8)} rules",
            "neon-violet",
        ),
        (
            "Best Fitness",
            f"{snap.get('best_fitness', 0.0):.1f}",
            f"Avg: {snap.get('avg_fitness', 0.0):.1f}",
            "neon-cyan",
        ),
        (
            "Proxy Drops",
            f"{proxy.get('dropped_attacks', 0)}",
            f"Total dropped: {proxy.get('dropped_total', 0)}",
            "neon-pink",
        ),
        (
            "Server Legit",
            f"{server.get('legit_received', 0)}",
            f"Health checks OK: {server.get('health_checks_ok', 0)}",
            "neon-blue",
        ),
        (
            "Attack Leaks",
            f"{server.get('attack_received', 0)}",
            f"Window: {buf.get('window_size', 0)}/{buf.get('capacity', 600)}",
            "neon-amber",
        ),
        (
            "Rule Applier",
            f"{applier.get('updates_applied', 0)} applied",
            f"Skip: {applier.get('updates_skipped_rate_limit', 0)} | "
            f"RB: {applier.get('rollbacks_triggered', 0)}",
            "neon-cyan",
        ),
    ]
    cards_html = "".join(
        '<div class="kpi-card">'
        f'<div class="kpi-label">{html.escape(lbl)}</div>'
        f'<div class="kpi-value {cls}">{html.escape(val)}</div>'
        f'<div class="kpi-sub">{html.escape(sub)}</div>'
        "</div>"
        for lbl, val, sub, cls in cards
    )

    tp = int(eval_stats.get("tp", 0))
    tn = int(eval_stats.get("tn", 0))
    fn = int(eval_stats.get("fn", 0))
    fp = int(eval_stats.get("fp", 0))
    total = tp + tn + fn + fp
    acc_pct = ((tp + tn) / total * 100.0) if total > 0 else 0.0
    circumference = 163.36  # 2 * pi * 26
    dash_offset = circumference * (1.0 - max(0.0, min(100.0, acc_pct)) / 100.0)
    ring_color = "#00f5d4" if acc_pct >= 85 else ("#ffb703" if acc_pct >= 60 else "#ff2a85")

    outcomes = [
        ("Attacks Caught (TP)", tp, "#00f5d4", "neon-cyan"),
        ("Legit Allowed (TN)", tn, "#00bbf9", "neon-blue"),
        ("Attacks Missed (FN)", fn, "#ff2a85", "neon-pink"),
        ("False Blocks (FP)", fp, "#ffb703", "neon-amber"),
    ]
    outcomes_html = ""
    for title, count, bar_color, txt_cls in outcomes:
        pct = (count / total * 100.0) if total > 0 else 0.0
        outcomes_html += (
            '<div class="outcome-item">'
            f'<div class="kpi-label">{html.escape(title)}</div>'
            f'<div class="kpi-value {txt_cls}" style="font-size:1.15rem;">{count} '
            f'<span style="font-size:0.76rem;color:#64748b;">({pct:.1f}%)</span></div>'
            '<div class="outcome-bar-bg">'
            f'<div class="outcome-bar-fill" style="width:{pct:.1f}%;background:{bar_color};"></div>'
            "</div></div>"
        )

    return f"""
    <div class="cyber-banner">
        <div>
            <h1 class="cyber-title">🧬 GENETIC FIREWALL // CYBER COMMAND</h1>
            <div class="cyber-subtitle">
                Adaptive Evolutionary Packet Filter &bull; {html.escape(port_info)}
            </div>
        </div>
        <div class="status-pill {pill_cls}">{pill_text}</div>
    </div>
    <div class="kpi-grid">{cards_html}</div>
    <div class="shield-strip">
        <div style="display:flex;align-items:center;gap:14px;">
            <svg width="64" height="64" viewBox="0 0 64 64">
                <circle cx="32" cy="32" r="26" fill="none"
                        stroke="rgba(148,163,184,0.18)" stroke-width="6"/>
                <circle cx="32" cy="32" r="26" fill="none"
                        stroke="{ring_color}" stroke-width="6" stroke-linecap="round"
                        stroke-dasharray="{circumference:.2f}"
                        stroke-dashoffset="{dash_offset:.2f}"
                        transform="rotate(-90 32 32)"/>
                <text x="32" y="36" text-anchor="middle" fill="#e2e8f0"
                      font-family="monospace" font-size="13" font-weight="700">
                    {acc_pct:.0f}%
                </text>
            </svg>
            <div>
                <div class="kpi-label">Shield Accuracy</div>
                <div class="kpi-value neon-cyan" style="font-size:1.25rem;">{acc_pct:.1f}%</div>
                <div class="kpi-sub">{total} window packets</div>
            </div>
        </div>
        <div class="outcome-bars">{outcomes_html}</div>
    </div>
    """


def render_cyber_rulebook_html(rows: List[Dict[str, str]]) -> str:
    """Renders the enforced rulebook as a flicker-free styled HTML table."""
    if not rows:
        return ""
    body = ""
    for row in rows:
        order = html.escape(row["Order"])
        order_html = (
            f'<span class="badge badge-safe">{order}</span>'
            if "Safe" in row["Order"]
            else f"<strong>{order}</strong>"
        )
        act = html.escape(row["Action"])
        act_cls = "badge-drop" if row["Action"] == "DROP" else "badge-allow"
        body += (
            "<tr>"
            f"<td>{order_html}</td>"
            f'<td><span class="badge {act_cls}">{act}</span></td>'
            f"<td>{html.escape(row['Protocol'])}</td>"
            f"<td>{html.escape(row['Source IP'])}</td>"
            f"<td>{html.escape(row['Dst Port'])}</td>"
            f"<td>{html.escape(row['Flags'])}</td>"
            "</tr>"
        )
    return (
        '<div class="cyber-table-wrap"><table class="cyber-table">'
        "<thead><tr>"
        "<th>Order</th><th>Action</th><th>Protocol</th>"
        "<th>Source IP</th><th>Dst Port</th><th>Flags</th>"
        "</tr></thead>"
        f"<tbody>{body}</tbody></table></div>"
    )


def render_cyber_packets_html(packets: List[Dict[str, Any]]) -> str:
    """Renders recent observed packets as a crisp zero-flash HTML table."""
    if not packets:
        return ""
    body = ""
    for pkt in packets:
        lbl = str(pkt.get("label", ""))
        lbl_cls = "badge-drop" if lbl == "MALICIOUS" else "badge-allow"
        body += (
            "<tr>"
            f"<td>{html.escape(str(pkt.get('src_ip', '')))}</td>"
            f"<td>{html.escape(str(pkt.get('dst_ip', '')))}</td>"
            f"<td>{html.escape(str(pkt.get('protocol', '')))}</td>"
            f"<td>{html.escape(str(pkt.get('dst_port', '')))}</td>"
            f"<td>{html.escape(str(pkt.get('flags', '')))}</td>"
            f'<td><span class="badge {lbl_cls}">{html.escape(lbl)}</span></td>'
            "</tr>"
        )
    return (
        '<div class="cyber-table-wrap"><table class="cyber-table">'
        "<thead><tr>"
        "<th>Source IP</th><th>Dest IP</th><th>Protocol</th>"
        "<th>Dst Port</th><th>Flags</th><th>Label</th>"
        "</tr></thead>"
        f"<tbody>{body}</tbody></table></div>"
    )


def _base_layout(title: str, height: int = 350) -> Dict[str, Any]:
    return {
        "title": {
            "text": title,
            "x": 0.01,
            "xanchor": "left",
            "y": 0.97,
            "yanchor": "top",
            "font": {"color": "#e2e8f0", "size": 15},
        },
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(13, 20, 38, 0.72)",
        "font": {"color": "#cbd5e1", "family": "Space Grotesk, sans-serif"},
        "height": height,
        "margin": {"l": 44, "r": 20, "t": 86, "b": 44},
        "uirevision": "cyber_live",
        "transition": {"duration": 0},
        "legend": {
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.02,
            "xanchor": "left",
            "x": 0.0,
            "bgcolor": "rgba(0,0,0,0)",
            "font": {"size": 11},
        },
        "xaxis": {
            "gridcolor": "rgba(148, 163, 184, 0.12)",
            "zerolinecolor": "rgba(148, 163, 184, 0.2)",
        },
        "yaxis": {
            "gridcolor": "rgba(148, 163, 184, 0.12)",
            "zerolinecolor": "rgba(148, 163, 184, 0.2)",
        },
    }


def build_fitness_chart(timeline: List[Dict[str, Any]]) -> go.Figure:
    """Builds a glowing Plotly line/area chart of Best vs. Avg fitness over generations."""
    fig = go.Figure()
    if timeline:
        gens = [p["generation"] for p in timeline]
        best = [p["best_fitness"] for p in timeline]
        avg = [p["avg_fitness"] for p in timeline]
        phases = [p.get("traffic_phase", "NORMAL") for p in timeline]

        fig.add_trace(
            go.Scatter(
                x=gens,
                y=best,
                name="Best Fitness",
                mode="lines+markers",
                line={"color": "#00f5d4", "width": 3, "shape": "spline"},
                marker={"size": 5, "color": "#00f5d4"},
                fill="tozeroy",
                fillcolor="rgba(0, 245, 212, 0.12)",
                customdata=phases,
                hovertemplate="Gen %{x}<br>Best: %{y:.1f}<br>Phase: %{customdata}<extra></extra>",
            )
        )
        fig.add_trace(
            go.Scatter(
                x=gens,
                y=avg,
                name="Population Avg",
                mode="lines",
                line={"color": "#a78bfa", "width": 2, "dash": "dot", "shape": "spline"},
                hovertemplate="Gen %{x}<br>Avg: %{y:.1f}<extra></extra>",
            )
        )
    else:
        fig.add_annotation(
            text="Start the firewall to watch fitness evolve live...",
            xref="paper",
            yref="paper",
            x=0.5,
            y=0.5,
            showarrow=False,
            font={"color": "#64748b", "size": 14},
        )

    layout = _base_layout("🧬 Real-Time Evolutionary Fitness", height=350)
    layout["xaxis"]["title"] = "Generation"
    layout["yaxis"]["title"] = "Fitness Score"
    fig.update_layout(**layout)
    return fig


def build_defense_timeline_chart(timeline: List[Dict[str, Any]]) -> go.Figure:
    """Visualizes Proxy Dropped vs. Server Legit Served vs. Attack Leaks over time."""
    fig = go.Figure()
    if timeline:
        gens = [p["generation"] for p in timeline]
        dropped = [p.get("proxy_dropped", 0) for p in timeline]
        legit = [p.get("server_legit", 0) for p in timeline]
        leaked = [p.get("server_leaked", 0) for p in timeline]

        fig.add_trace(
            go.Scatter(
                x=gens,
                y=dropped,
                name="Proxy Dropped",
                mode="lines",
                line={"color": "#ff2a85", "width": 3},
                fill="tozeroy",
                fillcolor="rgba(255, 42, 133, 0.14)",
            )
        )
        fig.add_trace(
            go.Scatter(
                x=gens,
                y=legit,
                name="Server Legit Served",
                mode="lines",
                line={"color": "#00bbf9", "width": 2.5},
            )
        )
        fig.add_trace(
            go.Scatter(
                x=gens,
                y=leaked,
                name="Attack Leaks",
                mode="lines",
                line={"color": "#ffb703", "width": 2, "dash": "dash"},
            )
        )
    else:
        fig.add_annotation(
            text="Awaiting Proxy -> Target Server packet flow...",
            xref="paper",
            yref="paper",
            x=0.5,
            y=0.5,
            showarrow=False,
            font={"color": "#64748b", "size": 14},
        )

    layout = _base_layout("🛡️ Live Packet Defense Stream", height=350)
    layout["xaxis"]["title"] = "Generation"
    layout["yaxis"]["title"] = "Cumulative Packets"
    fig.update_layout(**layout)
    return fig


def build_confusion_donut_chart(eval_stats: Dict[str, int]) -> go.Figure:
    """Donut chart breaking down TP, TN, FN, and FP outcomes."""
    tp = int(eval_stats.get("tp", 0))
    tn = int(eval_stats.get("tn", 0))
    fn = int(eval_stats.get("fn", 0))
    fp = int(eval_stats.get("fp", 0))
    total = tp + tn + fn + fp
    accuracy = ((tp + tn) / total * 100.0) if total > 0 else 0.0

    labels = [
        "Attacks Dropped (TP)",
        "Legit Allowed (TN)",
        "Attacks Missed (FN)",
        "False Blocks (FP)",
    ]
    values = [tp, tn, fn, fp] if total > 0 else [1, 1, 0, 0]
    colors = ["#00f5d4", "#00bbf9", "#ff2a85", "#ffb703"]

    fig = go.Figure(
        data=[
            go.Pie(
                labels=labels,
                values=values,
                hole=0.62,
                marker={"colors": colors, "line": {"color": "#0b1122", "width": 2}},
                textinfo="percent" if total > 0 else "none",
                hovertemplate="%{label}: %{value}<extra></extra>",
            )
        ]
    )
    fig.add_annotation(
        text=f"<b>{accuracy:.1f}%</b><br><span style='font-size:11px'>Accuracy</span>",
        x=0.5,
        y=0.5,
        showarrow=False,
        font={"size": 20, "color": "#e2e8f0"},
    )
    layout = _base_layout("🎯 Window Evaluation Outcomes", height=310)
    layout["margin"] = {"l": 16, "r": 16, "t": 46, "b": 16}
    layout["legend"] = {"orientation": "h", "y": -0.15, "font": {"size": 10}}
    fig.update_layout(**layout)
    return fig


def build_accuracy_gauge(accuracy_pct: float) -> go.Figure:
    """Cyber shield effectiveness gauge (0-100%)."""
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=accuracy_pct,
            number={"suffix": "%", "font": {"color": "#00f5d4", "size": 34}},
            title={"text": "🛡️ Shield Effectiveness", "font": {"color": "#e2e8f0", "size": 15}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#64748b"},
                "bar": {"color": "#00f5d4"},
                "bgcolor": "rgba(15, 23, 42, 0.8)",
                "borderwidth": 1,
                "bordercolor": "rgba(0, 245, 212, 0.3)",
                "steps": [
                    {"range": [0, 60], "color": "rgba(255, 42, 133, 0.25)"},
                    {"range": [60, 85], "color": "rgba(255, 183, 3, 0.22)"},
                    {"range": [85, 100], "color": "rgba(0, 245, 212, 0.20)"},
                ],
            },
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": "#cbd5e1", "family": "Space Grotesk, sans-serif"},
        height=310,
        margin={"l": 24, "r": 24, "t": 54, "b": 16},
    )
    return fig
