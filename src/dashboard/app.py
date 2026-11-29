import os
from pathlib import Path
import sys
from typing import Any, Dict

import pandas as pd
import streamlit as st

# Ensure project root is importable when launched via `streamlit run src/dashboard/app.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.dashboard.charts import (  # noqa: E402
    build_defense_timeline_chart,
    build_fitness_chart,
    get_cyber_css,
    render_banner_and_kpis_html,
    render_cyber_packets_html,
    render_cyber_rulebook_html,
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


def _render_sidebar(ctrl: FirewallDashboardController, snap: Dict[str, Any]) -> float:
    st.sidebar.markdown("## 🎛️ Command Controls")
    running = ctrl.is_running()
    has_started = ctrl.has_started()
    start_label = "▶ Resume" if (has_started and not running) else "🚀 Start"

    c1, c2, c3 = st.sidebar.columns(3)
    if c1.button(start_label, disabled=running, width="stretch"):
        ctrl.start(auto_cycle=st.session_state.get("auto_cycle_ui", True))
        st.rerun()
    if c2.button("⏸ Pause", disabled=not running, width="stretch"):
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

    refresh_sec = st.sidebar.slider(
        "HUD Refresh Interval (sec)",
        min_value=0.5,
        max_value=4.0,
        value=1.5,
        step=0.5,
    )

    st.sidebar.divider()
    st.sidebar.markdown("### ⚔️ Red Team Simulator")
    burst_count = st.sidebar.slider("Attack Burst Packets", 50, 500, 200, step=50)

    a1, a2 = st.sidebar.columns(2)
    if a1.button("🔥 SYN Flood", width="stretch"):
        if running:
            sent = ctrl.trigger_attack("syn-flood", count=burst_count)
            st.toast(f"Launched {sent} SYN Flood packets!", icon="🔥")
        else:
            st.sidebar.warning("Start or Resume the firewall first!")

    if a2.button("🔍 Port Scan", width="stretch"):
        if running:
            sent = ctrl.trigger_attack("port-scan", count=burst_count)
            st.toast(f"Launched {sent} Port Scan probes!", icon="🔍")
        else:
            st.sidebar.warning("Start or Resume the firewall first!")

    if st.sidebar.button("🌊 UDP Flood", width="stretch"):
        if running:
            sent = ctrl.trigger_attack("udp-flood", count=burst_count)
            st.toast(f"Launched {sent} UDP Flood packets!", icon="🌊")
        else:
            st.sidebar.warning("Start or Resume the firewall first!")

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

    return float(refresh_sec)


def _render_live_tabs(snap: Dict[str, Any]) -> None:
    tab_rules, tab_os, tab_packets = st.tabs(
        [
            "🛡️ Active Enforced Rulebook",
            "🐧 OS Translations (iptables & pf)",
            "📡 Live Packet Inspector",
        ]
    )

    with tab_rules:
        active_rules = snap.get("active_rules") or snap.get("best_rules", [])
        safety_count = int(snap.get("safety_count", 0)) if snap.get("active_rules") else 0
        if active_rules:
            rows = rules_to_rows(active_rules, safety_count=safety_count)
            st.markdown(render_cyber_rulebook_html(rows), unsafe_allow_html=True)
        else:
            st.info("Press **🚀 Start** in the sidebar to evolve and enforce firewall rules.")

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
            st.markdown(render_cyber_packets_html(recent), unsafe_allow_html=True)
        else:
            st.info("No live packets captured in window yet.")


def _render_history_section() -> None:
    with st.expander("📜 Experiment History & Exported Rules (Static Log Explorer)", expanded=False):
        if st.button("🔄 Refresh History from Disk"):
            st.rerun()

        history = load_generation_history(PROJECT_ROOT / "logs" / "generations.jsonl")
        if history:
            st.plotly_chart(
                build_fitness_chart(history),
                width="stretch",
                theme=None,
                config={"displayModeBar": False},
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

        rules_file = PROJECT_ROOT / "logs" / "best_rules.txt"
        if rules_file.exists():
            st.code(rules_file.read_text(encoding="utf-8"), language="text")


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
    refresh_sec = _render_sidebar(ctrl, initial_snap)

    run_interval = refresh_sec if ctrl.is_running() else None

    @st.fragment(run_every=run_interval)
    def live_hud() -> None:
        snap = ctrl.get_snapshot()
        st.markdown(render_banner_and_kpis_html(snap), unsafe_allow_html=True)

        timeline = snap.get("timeline", [])
        c_left, c_right = st.columns(2)
        c_left.plotly_chart(
            build_fitness_chart(timeline),
            width="stretch",
            theme=None,
            config={"displayModeBar": False},
            key="live_fitness_chart",
        )
        c_right.plotly_chart(
            build_defense_timeline_chart(timeline),
            width="stretch",
            theme=None,
            config={"displayModeBar": False},
            key="live_defense_chart",
        )

        _render_live_tabs(snap)

    live_hud()
    _render_history_section()


if __name__ == "__main__":
    main()
elif st.runtime.exists():
    main()
elif os.environ.get("GF_STREAMLIT_TEST") == "1":
    main()
