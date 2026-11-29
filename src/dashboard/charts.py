from typing import Any, Dict, List

import plotly.graph_objects as go


def get_cyber_css() -> str:
    """Returns custom CSS for a flamboyant dark cyber-command Streamlit HUD."""
    return """
    <style>
        .stApp {
            background: radial-gradient(
                circle at 15% 15%, #131c38 0%, #070b14 55%, #04060c 100%
            );
            color: #e2e8f0;
            font-family: 'Space Grotesk', -apple-system, BlinkMacSystemFont, sans-serif;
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
            padding: 18px 24px;
            margin-bottom: 18px;
            box-shadow: 0 0 28px rgba(0, 245, 212, 0.12);
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
        }

        .cyber-title {
            font-size: 1.75rem;
            font-weight: 700;
            background: linear-gradient(90deg, #00f5d4, #00bbf9, #ff4ecd);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            letter-spacing: 0.5px;
            margin: 0;
        }

        .cyber-subtitle {
            color: #94a3b8;
            font-size: 0.92rem;
            margin-top: 4px;
        }

        .status-pill {
            font-family: 'JetBrains Mono', monospace;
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
            background: rgba(255, 42, 133, 0.22);
            color: #ff4d94;
            border: 1px solid #ff2a85;
            animation: pulse-alert 1.2s infinite;
        }

        .pill-idle {
            background: rgba(148, 163, 184, 0.15);
            color: #cbd5e1;
            border: 1px solid rgba(148, 163, 184, 0.4);
        }

        @keyframes pulse-alert {
            0% { box-shadow: 0 0 8px rgba(255, 42, 133, 0.45); }
            50% { box-shadow: 0 0 24px rgba(255, 42, 133, 0.95); }
            100% { box-shadow: 0 0 8px rgba(255, 42, 133, 0.45); }
        }

        .kpi-card {
            background: rgba(15, 23, 42, 0.72);
            border: 1px solid rgba(123, 97, 255, 0.3);
            border-radius: 14px;
            padding: 14px 16px;
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.35);
            backdrop-filter: blur(8px);
        }

        .kpi-label {
            font-size: 0.76rem;
            text-transform: uppercase;
            letter-spacing: 0.9px;
            color: #94a3b8;
        }

        .kpi-value {
            font-family: 'JetBrains Mono', monospace;
            font-size: 1.55rem;
            font-weight: 700;
            margin-top: 4px;
        }

        .kpi-sub {
            font-size: 0.78rem;
            color: #64748b;
            margin-top: 2px;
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


def _base_layout(title: str, height: int = 330) -> Dict[str, Any]:
    return {
        "title": {"text": title, "font": {"color": "#e2e8f0", "size": 15}},
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(13, 20, 38, 0.72)",
        "font": {"color": "#cbd5e1", "family": "Space Grotesk, sans-serif"},
        "height": height,
        "margin": {"l": 42, "r": 20, "t": 46, "b": 38},
        "legend": {
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.02,
            "xanchor": "right",
            "x": 1,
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

    layout = _base_layout("🧬 Real-Time Evolutionary Fitness", height=340)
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

    layout = _base_layout("🛡️ Live Packet Defense Stream", height=340)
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
