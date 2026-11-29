import html
import os
from pathlib import Path
import sys
from typing import Any, Dict, List

import pandas as pd
import streamlit as st

# Ensure project root is importable when launched via `streamlit run src/dashboard/app.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.dashboard.charts import (  # noqa: E402
    build_accuracy_gauge,
    build_confusion_donut_chart,
    build_defense_timeline_chart,
    build_fitness_chart,
    get_cyber_css,
)
from src.dashboard.controller import (  # noqa: E402
    FirewallDashboardController,
    load_generation_history,
    rules_to_rows,
)


def _get_controller() -> FirewallDashboardController:
    if "fw_controller" not in st.session_state:
        use_proxy = os.environ.get("GF_DASHBOARD_NO_PROXY") != "1"
        st.session_state["fw_controller"] = FirewallDashboardController(
            use_proxy=use_proxy
        )
    return st.session_state["fw_controller"]


def _render_banner(phase: str, running: bool, proxy_port: Any, server_port: Any) -> None:
    if not running:
        pill_cls, pill_text = "pill-idle", "⚪ STANDBY"
    elif phase == "NORMAL":
        pill_cls, pill_text = "pill-normal", "🟢 SHIELD NOMINAL"
    else:
        pill_cls, pill_text = "pill-attack", f"🚨 THREAT: {html.escape(phase)}"

    port_info = (
        f"Proxy 127.0.0.1:{proxy_port} -> Server 127.0.0.1:{server_port}"
        if proxy_port and server_port
        else "Observe / In-Process Mode"
    )
    st.markdown(
        f"""
        <div class="cyber-banner">
            <div>
                <h1 class="cyber-title">🧬 GENETIC FIREWALL // CYBER COMMAND</h1>
                <div class="cyber-subtitle">
                    Adaptive Evolutionary Packet Filter &bull; {html.escape(port_info)}
                </div>
            </div>
            <div class="status-pill {pill_cls}">{pill_text}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _kpi_card(label: str, value: str, sub: str, color_cls: str) -> str:
    return (
        '<div class="kpi-card">'
        f'<div class="kpi-label">{html.escape(label)}</div>'
        f'<div class="kpi-value {color_cls}">{html.escape(value)}</div>'
        f'<div class="kpi-sub">{html.escape(sub)}</div>'
        "</div>"
    )


def _render_kpis(snap: Dict[str, Any]) -> None:
    buf = snap.get("buffer_stats", {})
    proxy = snap.get("proxy_stats", {})
    server = snap.get("server_stats", {})
    applier = snap.get("applier_stats", {})
    hp = snap.get("hyperparams", {})

    cols = st.columns(6)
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
    for col, (lbl, val, sub, cls) in zip(cols, cards):
        col.markdown(_kpi_card(lbl, val, sub, cls), unsafe_allow_html=True)


def _style_rule_action(val: str) -> str:
    if val == "DROP":
        return "color: #ff4d94; font-weight: bold;"
    if val == "ALLOW":
        return "color: #00f5d4; font-weight: bold;"
    return ""


def _style_packet_label(val: str) -> str:
    if val == "MALICIOUS":
        return "color: #ff4d94; font-weight: bold;"
    if val == "LEGIT":
        return "color: #00f5d4; font-weight: bold;"
    return ""


def _render_sidebar(ctrl: FirewallDashboardController, snap: Dict[str, Any]) -> None:
    st.sidebar.markdown("## 🎛️ Command Controls")
    running = ctrl.is_running()

    c1, c2, c3 = st.sidebar.columns(3)
    if c1.button("🚀 Start", disabled=running, width="stretch"):
        ctrl.start(auto_cycle=st.session_state.get("auto_cycle_ui", True))
        st.rerun()
    if c2.button("🛑 Stop", disabled=not running, width="stretch"):
        ctrl.stop()
        st.rerun()
    if c3.button("🔄 Reset", width="stretch"):
        ctrl.reset(auto_cycle=st.session_state.get("auto_cycle_ui", True))
        st.rerun()

    auto_cycle = st.sidebar.toggle(
        "Auto-Cycle Traffic Phases",
        value=snap.get("auto_cycle", True),
        key="auto_cycle_ui",
    )
    if running and auto_cycle != snap.get("auto_cycle", True):
        ctrl.set_auto_cycle(auto_cycle)

    st.sidebar.divider()
    st.sidebar.markdown("### ⚔️ Red Team Simulator")
    burst_count = st.sidebar.slider("Attack Burst Packets", 50, 500, 200, step=50)

    a1, a2 = st.sidebar.columns(2)
    if a1.button("🔥 SYN Flood", width="stretch"):
        if running:
            sent = ctrl.trigger_attack("syn-flood", count=burst_count)
            st.toast(f"Launched {sent} SYN Flood packets!", icon="🔥")
        else:
            st.sidebar.warning("Start the firewall first!")

    if a2.button("🔍 Port Scan", width="stretch"):
        if running:
            sent = ctrl.trigger_attack("port-scan", count=burst_count)
            st.toast(f"Launched {sent} Port Scan probes!", icon="🔍")
        else:
            st.sidebar.warning("Start the firewall first!")

    if st.sidebar.button("🌊 UDP Flood", width="stretch"):
        if running:
            sent = ctrl.trigger_attack("udp-flood", count=burst_count)
            st.toast(f"Launched {sent} UDP Flood packets!", icon="🌊")
        else:
            st.sidebar.warning("Start the firewall first!")

    st.sidebar.divider()
    st.sidebar.markdown("### 🧬 Live Evolution Tuning")
    hp = snap.get("hyperparams", {})
    mut_rate = st.sidebar.slider(
        "Mutation Rate",
        min_value=0.005,
        max_value=0.15,
        value=float(hp.get("mutation_rate", 0.03)),
        step=0.005,
        format="%.3f",
    )
    imm_rate = st.sidebar.slider(
        "Random Immigrants Rate",
        min_value=0.00,
        max_value=0.40,
        value=float(hp.get("immigrant_rate", 0.12)),
        step=0.02,
        format="%.2f",
    )
    cooldown = st.sidebar.slider(
        "Update Cooldown (Gens)",
        min_value=1,
        max_value=20,
        value=int(hp.get("min_generations_between_updates", 8)),
        step=1,
    )
    if st.sidebar.button("⚡ Apply Parameters", width="stretch"):
        ctrl.update_hyperparameters(
            mutation_rate=mut_rate,
            immigrant_rate=imm_rate,
            min_generations_between_updates=cooldown,
        )
        st.toast("Updated live GA & Applier parameters!", icon="⚡")

    st.sidebar.divider()
    st.sidebar.markdown("### 🛟 Safety Override")
    if st.sidebar.button("⏪ Manual Rollback", disabled=not running, width="stretch"):
        if ctrl.manual_rollback():
            st.toast("Rolled back to backed-up safe ruleset!", icon="⏪")
        else:
            st.sidebar.info("No previous backup snapshot yet.")


def _render_tabs(snap: Dict[str, Any]) -> None:
    tab_rules, tab_os, tab_packets, tab_history = st.tabs(
        [
            "🛡️ Active Enforced Rulebook",
            "🐧 OS Translations (iptables & pf)",
            "📡 Live Packet Inspector",
            "📜 Experiment History",
        ]
    )

    with tab_rules:
        active_rules = snap.get("active_rules") or snap.get("best_rules", [])
        safety_count = int(snap.get("safety_count", 0)) if snap.get("active_rules") else 0
        if active_rules:
            df_rules = pd.DataFrame(rules_to_rows(active_rules, safety_count=safety_count))
            styled_rules = df_rules.style.map(_style_rule_action, subset=["Action"])
            st.dataframe(styled_rules, width="stretch", hide_index=True)
        else:
            st.info("Press **🚀 Start** in the sidebar to evolve and enforce firewall rules.")

        rules_file = PROJECT_ROOT / "logs" / "best_rules.txt"
        if rules_file.exists():
            with st.expander("📄 Latest Exported Rules File (logs/best_rules.txt)"):
                st.code(rules_file.read_text(encoding="utf-8"), language="text")

    with tab_os:
        col_ipt, col_pf = st.columns(2)
        ipt_lines = snap.get("iptables_preview", [])
        pf_lines = snap.get("pf_preview", [])
        col_ipt.markdown("**Linux `iptables` (Dry-Run)**")
        col_ipt.code(
            "\n".join(ipt_lines) if ipt_lines else "# Start firewall to generate commands",
            language="bash",
        )
        col_pf.markdown("**macOS `pf` / `pfctl` (Dry-Run)**")
        col_pf.code(
            "\n".join(pf_lines) if pf_lines else "# Start firewall to generate pf rules",
            language="text",
        )

    with tab_packets:
        recent = snap.get("recent_packets", [])
        if recent:
            cols_to_show = ["src_ip", "dst_ip", "protocol", "dst_port", "flags", "label"]
            clean_rows: List[Dict[str, Any]] = [
                {k: pkt.get(k, "") for k in cols_to_show} for pkt in recent
            ]
            df_pkts = pd.DataFrame(clean_rows)
            styled_pkts = df_pkts.style.map(_style_packet_label, subset=["label"])
            st.dataframe(styled_pkts, width="stretch", hide_index=True)
        else:
            st.info("No live packets captured in window yet.")

    with tab_history:
        history = load_generation_history(PROJECT_ROOT / "logs" / "generations.jsonl")
        if history:
            st.plotly_chart(
                build_fitness_chart(history),
                width="stretch",
                theme=None,
                key="history_fitness_chart",
            )
            preview_rows = [
                {
                    "Gen": h.get("generation"),
                    "Phase": h.get("traffic_phase"),
                    "Best Fitness": h.get("best_fitness"),
                    "Avg Fitness": h.get("avg_fitness"),
                    "TP": h.get("stats", {}).get("tp", 0),
                    "TN": h.get("stats", {}).get("tn", 0),
                    "FN": h.get("stats", {}).get("fn", 0),
                    "FP": h.get("stats", {}).get("fp", 0),
                }
                for h in reversed(history[-50:])
            ]
            st.dataframe(pd.DataFrame(preview_rows), width="stretch", hide_index=True)
        else:
            st.info("No logged runs found in `logs/generations.jsonl` yet.")


def main() -> None:
    st.set_page_config(
        page_title="Genetic Firewall | Cyber Command",
        page_icon="🧬",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(get_cyber_css(), unsafe_allow_html=True)

    ctrl = _get_controller()
    initial_snap = ctrl.get_snapshot()
    _render_sidebar(ctrl, initial_snap)

    run_interval = 1.0 if ctrl.is_running() else None

    @st.fragment(run_every=run_interval)
    def live_hud() -> None:
        snap = ctrl.get_snapshot()
        _render_banner(
            phase=snap.get("traffic_phase", "IDLE"),
            running=snap.get("running", False),
            proxy_port=snap.get("proxy_port"),
            server_port=snap.get("server_port"),
        )
        _render_kpis(snap)
        st.markdown("<div style='height: 12px'></div>", unsafe_allow_html=True)

        timeline = snap.get("timeline", [])
        c_left, c_right = st.columns(2)
        c_left.plotly_chart(
            build_fitness_chart(timeline),
            width="stretch",
            theme=None,
            key="live_fitness_chart",
        )
        c_right.plotly_chart(
            build_defense_timeline_chart(timeline),
            width="stretch",
            theme=None,
            key="live_defense_chart",
        )

        eval_stats = snap.get("eval_stats", {})
        total_eval = sum(eval_stats.values())
        acc_pct = (
            ((eval_stats.get("tp", 0) + eval_stats.get("tn", 0)) / total_eval * 100.0)
            if total_eval > 0
            else 0.0
        )

        g_left, g_right = st.columns(2)
        g_left.plotly_chart(
            build_accuracy_gauge(acc_pct),
            width="stretch",
            theme=None,
            key="live_shield_gauge",
        )
        g_right.plotly_chart(
            build_confusion_donut_chart(eval_stats),
            width="stretch",
            theme=None,
            key="live_confusion_donut",
        )

        _render_tabs(snap)

    live_hud()


if __name__ == "__main__":
    main()
elif st.runtime.exists():
    main()
elif os.environ.get("GF_STREAMLIT_TEST") == "1":
    main()
