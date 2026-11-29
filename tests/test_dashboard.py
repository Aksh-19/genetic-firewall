import json
import time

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
