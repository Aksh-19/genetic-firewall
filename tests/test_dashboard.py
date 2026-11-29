import json
import os
from pathlib import Path
import time

from streamlit.testing.v1 import AppTest

from src.dashboard.charts import (
    build_accuracy_gauge,
    build_confusion_donut_chart,
    build_defense_timeline_chart,
    build_fitness_chart,
    get_cyber_css,
)
from src.dashboard.controller import (
    FirewallDashboardController,
    load_generation_history,
    rules_to_rows,
)
from src.firewall.rule import Rule


def test_controller_lifecycle_and_attack_injection(tmp_path):
    ctrl = FirewallDashboardController(use_proxy=False, log_dir=tmp_path)
    assert ctrl.is_running() is False

    ctrl.start(auto_cycle=False)
    assert ctrl.is_running() is True

    # Wait briefly for buffer warmup + a couple of GA generations
    deadline = time.monotonic() + 4.0
    snap = ctrl.get_snapshot()
    while snap["generation"] < 2 and time.monotonic() < deadline:
        time.sleep(0.1)
        snap = ctrl.get_snapshot()

    assert snap["generation"] >= 2
    assert len(snap["timeline"]) >= 2
    assert len(snap["active_rules"]) >= 1
    assert (tmp_path / "best_rules.txt").exists()
    assert (tmp_path / "generations.jsonl").exists()

    # Live parameter update and on-demand attack injection
    ctrl.update_hyperparameters(
        mutation_rate=0.05,
        immigrant_rate=0.20,
        min_generations_between_updates=4,
    )
    injected = ctrl.trigger_attack("syn-flood", count=25)
    assert injected == 25

    snap_after = ctrl.get_snapshot()
    assert snap_after["buffer_stats"]["total_received"] >= 25
    assert snap_after["hyperparams"]["mutation_rate"] == 0.05

    # Reset and clean stop
    ctrl.reset(auto_cycle=False)
    assert ctrl.is_running() is True
    ctrl.stop()
    assert ctrl.is_running() is False


def test_load_generation_history_and_rules_to_rows(tmp_path):
    log_file = tmp_path / "generations.jsonl"
    records = [
        {"generation": 1, "best_fitness": 120.0, "avg_fitness": 40.0},
        {"generation": 2, "best_fitness": 240.0, "avg_fitness": 110.0},
    ]
    log_file.write_text(
        "\n".join(json.dumps(r) for r in records) + "\nbad json line\n",
        encoding="utf-8",
    )

    loaded = load_generation_history(log_file, limit=10)
    assert len(loaded) == 2
    assert loaded[-1]["best_fitness"] == 240.0

    rules = [
        Rule("TCP", 22, "ANY", "ALLOW"),
        Rule("TCP", 80, "SYN_ONLY", "DROP", src_ip="203.0.113.0/24"),
    ]
    rows = rules_to_rows(rules, safety_count=1)
    assert rows[0]["Order"] == "🔒 Safe 1"
    assert rows[1]["Order"] == "Rule 1"
    assert rows[1]["Source IP"] == "203.0.113.0/24"
    assert rows[1]["Flags"] == "[SYN, !ACK]"


def test_plotly_charts_and_css_render_cleanly():
    css = get_cyber_css()
    assert "<style>" in css and "cyber-banner" in css

    # Empty state figures
    assert len(build_fitness_chart([]).data) == 0
    assert len(build_defense_timeline_chart([]).data) == 0
    assert len(build_confusion_donut_chart({}).data) == 1
    assert len(build_accuracy_gauge(0.0).data) == 1

    # Populated timeline figures
    sample_timeline = [
        {
            "generation": 1,
            "best_fitness": 120.0,
            "avg_fitness": 45.0,
            "traffic_phase": "NORMAL",
            "proxy_dropped": 0,
            "server_legit": 50,
            "server_leaked": 0,
        },
        {
            "generation": 2,
            "best_fitness": 340.0,
            "avg_fitness": 210.0,
            "traffic_phase": "SYN_FLOOD",
            "proxy_dropped": 150,
            "server_legit": 90,
            "server_leaked": 12,
        },
    ]
    assert len(build_fitness_chart(sample_timeline).data) == 2
    assert len(build_defense_timeline_chart(sample_timeline).data) == 3
    donut = build_confusion_donut_chart({"tp": 150, "tn": 90, "fn": 0, "fp": 1})
    assert donut.data[0].values == (150, 90, 0, 1)


def test_streamlit_app_renders_and_controls(monkeypatch):
    monkeypatch.setenv("GF_DASHBOARD_NO_PROXY", "1")
    monkeypatch.setenv("GF_STREAMLIT_TEST", "1")

    app_path = Path(__file__).resolve().parent.parent / "src" / "dashboard" / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=10)
    at.run()
    assert not at.exception

    # Click Start in sidebar
    start_btn = [b for b in at.sidebar.button if "Start" in b.label][0]
    start_btn.click().run()
    assert not at.exception

    ctrl = at.session_state["fw_controller"]
    assert ctrl.is_running() is True

    # Trigger a simulated SYN flood burst from the UI button
    syn_btn = [b for b in at.sidebar.button if "SYN Flood" in b.label][0]
    syn_btn.click().run()
    assert not at.exception

    # Click Stop cleanly so background threads terminate before test ends
    stop_btn = [b for b in at.sidebar.button if "Stop" in b.label][0]
    stop_btn.click().run()
    assert not at.exception
    assert ctrl.is_running() is False
    assert os.environ.get("GF_DASHBOARD_NO_PROXY") == "1"
