from collections import deque
from datetime import datetime, timezone
import json
from pathlib import Path
import threading
from typing import Any, Deque, Dict, List, Optional, Union
import yaml

from src.firewall.applier import (
    PacketFilterProxy,
    RuleApplier,
    TargetServer,
    check_proxy_connectivity,
    translate_ruleset_to_iptables,
    translate_ruleset_to_pf,
)
from src.firewall.evaluator import create_firewall_fitness_fn, evaluate_ruleset
from src.firewall.exporter import GenerationLogger, export_best_rules
from src.firewall.rule import BITS_PER_RULE, Rule, decode_chromosome_to_ruleset
from src.ga.engine import GAEngine
from src.traffic.buffer import RollingTrafficBuffer
from src.traffic.labeler import HeuristicLabeler
from src.traffic.simulator import (
    LiveTrafficStream,
    make_port_scan_packet,
    make_syn_flood_packet,
    make_udp_flood_packet,
    send_external_attack,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def load_generation_history(
    log_path: Union[str, Path] = PROJECT_ROOT / "logs" / "generations.jsonl",
    limit: int = 250,
) -> List[Dict[str, Any]]:
    """Loads recent generation records from a JSONL log file safely."""
    path = Path(log_path)
    if not path.exists():
        return []

    records: Deque[Dict[str, Any]] = deque(maxlen=limit)
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                records.append(json.loads(stripped))
            except ValueError:
                continue
    return list(records)


class FirewallDashboardController:
    """
    Thread-safe lifecycle & telemetry controller bridging the Streamlit UI to
    TargetServer, PacketFilterProxy, LiveTrafficStream, GAEngine, and RuleApplier.
    Designed to live inside st.session_state across Streamlit script reruns.
    """

    def __init__(
        self,
        config_path: Union[str, Path] = PROJECT_ROOT / "configs" / "default.yaml",
        use_proxy: bool = True,
        log_dir: Optional[Union[str, Path]] = None,
    ):
        self.config_path = Path(config_path)
        self.use_proxy = use_proxy
        self.log_dir = Path(log_dir) if log_dir is not None else (PROJECT_ROOT / "logs")
        self.cfg = self._load_config()

        self._lock = threading.Lock()
        self._stop_event: Optional[threading.Event] = None
        self._ga_thread: Optional[threading.Thread] = None
        self._stream: Optional[LiveTrafficStream] = None
        self._proxy: Optional[PacketFilterProxy] = None
        self._server: Optional[TargetServer] = None
        self._buffer: Optional[RollingTrafficBuffer] = None
        self._engine: Optional[GAEngine] = None
        self._applier: Optional[RuleApplier] = None
        self._logger: Optional[GenerationLogger] = None

        self._proxy_port: Optional[int] = None
        self._server_port: Optional[int] = None
        self._running = False
        self._initialized = False

        self._proxy_base: Dict[str, int] = self._zero_proxy_stats()
        self._server_base: Dict[str, int] = self._zero_server_stats()

        self._timeline: Deque[Dict[str, Any]] = deque(maxlen=240)
        self._latest_state: Dict[str, Any] = self._empty_state()

    @staticmethod
    def _zero_proxy_stats() -> Dict[str, int]:
        return {
            "received_total": 0,
            "forwarded_total": 0,
            "dropped_total": 0,
            "dropped_attacks": 0,
            "dropped_legit": 0,
        }

    @staticmethod
    def _zero_server_stats() -> Dict[str, int]:
        return {
            "total_received": 0,
            "legit_received": 0,
            "attack_received": 0,
            "health_checks_ok": 0,
        }

    @staticmethod
    def _sum_counters(base: Dict[str, int], delta: Dict[str, int]) -> Dict[str, int]:
        return {k: int(base.get(k, 0)) + int(delta.get(k, 0)) for k in base}

    def _load_config(self) -> Dict[str, Any]:
        if self.config_path.exists():
            with self.config_path.open("r", encoding="utf-8") as fh:
                return yaml.safe_load(fh) or {}
        return {}

    def _empty_state(self) -> Dict[str, Any]:
        ga_cfg = self.cfg.get("ga", {})
        tr_cfg = self.cfg.get("traffic", {})
        ap_cfg = self.cfg.get("applier", {})
        return {
            "running": False,
            "use_proxy": self.use_proxy,
            "proxy_port": self._proxy_port,
            "server_port": self._server_port,
            "traffic_phase": "IDLE",
            "auto_cycle": True,
            "generation": 0,
            "best_fitness": 0.0,
            "avg_fitness": 0.0,
            "eval_stats": {"tp": 0, "tn": 0, "fp": 0, "fn": 0},
            "buffer_stats": {
                "window_size": 0,
                "capacity": int(tr_cfg.get("buffer_capacity", 600)),
                "total_received": 0,
                "legit_count": 0,
                "malicious_count": 0,
            },
            "proxy_stats": {
                "received_total": 0,
                "forwarded_total": 0,
                "dropped_total": 0,
                "dropped_attacks": 0,
                "dropped_legit": 0,
            },
            "server_stats": {
                "total_received": 0,
                "legit_received": 0,
                "attack_received": 0,
                "health_checks_ok": 0,
            },
            "applier_stats": {
                "active_rule_count": 1,
                "active_rules": [],
                "updates_applied": 0,
                "updates_skipped_rate_limit": 0,
                "rollbacks_triggered": 0,
                "last_status": "IDLE",
            },
            "best_rules": [],
            "active_rules": [],
            "safety_count": 1,
            "iptables_preview": [],
            "pf_preview": [],
            "recent_packets": [],
            "hyperparams": {
                "rules_count": int(ga_cfg.get("rules_count", 8)),
                "population_size": int(ga_cfg.get("population_size", 50)),
                "mutation_rate": float(ga_cfg.get("mutation_rate", 0.03)),
                "immigrant_rate": float(ga_cfg.get("immigrant_rate", 0.12)),
                "min_generations_between_updates": int(
                    ap_cfg.get("min_generations_between_updates", 8)
                ),
            },
        }

    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def has_started(self) -> bool:
        with self._lock:
            return self._initialized

    def start(self, auto_cycle: bool = True) -> None:
        """Starts fresh (first run / after Reset) or resumes from Pause."""
        with self._lock:
            if self._running:
                return

            ga_cfg = self.cfg.get("ga", {})
            tr_cfg = self.cfg.get("traffic", {})
            lb_cfg = self.cfg.get("labeler", {})
            ap_cfg = self.cfg.get("applier", {})
            rules_count = int(ga_cfg.get("rules_count", 8))

            resuming = (
                self._initialized
                and self._buffer is not None
                and self._engine is not None
                and self._applier is not None
                and self._logger is not None
            )

            if not resuming:
                labeler = HeuristicLabeler(
                    window_seconds=float(lb_cfg.get("window_seconds", 5.0)),
                    syn_threshold=int(lb_cfg.get("syn_threshold", 10)),
                    subnet_syn_threshold=int(lb_cfg.get("subnet_syn_threshold", 18)),
                    port_scan_threshold=int(lb_cfg.get("port_scan_threshold", 6)),
                    udp_threshold=int(lb_cfg.get("udp_threshold", 15)),
                    subnet_udp_threshold=int(lb_cfg.get("subnet_udp_threshold", 20)),
                )
                buffer = RollingTrafficBuffer(
                    capacity=int(tr_cfg.get("buffer_capacity", 600)),
                    labeler=labeler,
                )
                engine = GAEngine(
                    chromosome_length=rules_count * BITS_PER_RULE,
                    population_size=int(ga_cfg.get("population_size", 50)),
                    crossover_rate=float(ga_cfg.get("crossover_rate", 0.85)),
                    mutation_rate=float(ga_cfg.get("mutation_rate", 0.03)),
                    tournament_size=int(ga_cfg.get("tournament_size", 3)),
                    elitism_count=int(ga_cfg.get("elitism_count", 2)),
                    immigrant_rate=float(ga_cfg.get("immigrant_rate", 0.12)),
                )
                self.log_dir.mkdir(parents=True, exist_ok=True)
                logger = GenerationLogger(log_path=self.log_dir / "generations.jsonl")
                applier: Optional[RuleApplier] = None
            else:
                assert self._buffer is not None
                assert self._engine is not None
                assert self._applier is not None
                assert self._logger is not None
                buffer = self._buffer
                engine = self._engine
                applier = self._applier
                logger = self._logger

            stop_event = threading.Event()
            proxy: Optional[PacketFilterProxy] = None
            server: Optional[TargetServer] = None
            proxy_port: Optional[int] = None
            server_port: Optional[int] = None
            health_fn = None

            if self.use_proxy:
                server_host = str(ap_cfg.get("server_host", "127.0.0.1"))
                proxy_host = str(ap_cfg.get("proxy_host", "127.0.0.1"))
                health_timeout = float(ap_cfg.get("health_check_timeout", 0.5))

                server = TargetServer(host=server_host, port=0)
                server_port = server.start(stop_event)

                existing_rules = (
                    applier.stats()["active_rules"] if applier is not None else None
                )
                proxy = PacketFilterProxy(
                    listen_host=proxy_host,
                    listen_port=0,
                    target_host=server_host,
                    target_port=server_port,
                    traffic_buffer=buffer,
                    initial_rules=existing_rules,
                )
                proxy_port = proxy.start(stop_event)
                health_fn = lambda: check_proxy_connectivity(  # noqa: E731
                    proxy_host, proxy_port, timeout=health_timeout
                )
            else:
                health_timeout = 0.5

            if applier is None:
                applier = RuleApplier(
                    proxy=proxy,
                    min_generations_between_updates=int(
                        ap_cfg.get("min_generations_between_updates", 8)
                    ),
                    min_fitness_improvement_pct=float(
                        ap_cfg.get("min_fitness_improvement_pct", 0.05)
                    ),
                    health_check_fn=health_fn,
                    rollback_timeout=health_timeout * 2.0,
                    dry_run_export_dir=self.log_dir,
                )
            else:
                applier.proxy = proxy
                applier.health_check_fn = health_fn
                if proxy is not None:
                    proxy.set_rules(applier.stats()["active_rules"])

            stream = LiveTrafficStream(
                buffer=buffer,
                legit_pps=float(tr_cfg.get("legit_pps", 20.0)),
                attack_pps=float(tr_cfg.get("attack_pps", 80.0)),
                phase_duration=float(tr_cfg.get("phase_duration", 10.0)),
                auto_cycle=auto_cycle,
                udp_listen_port=None,
                proxy_host="127.0.0.1" if self.use_proxy else None,
                proxy_port=proxy_port if self.use_proxy else None,
            )

            self._stop_event = stop_event
            self._buffer = buffer
            self._server = server
            self._proxy = proxy
            self._proxy_port = proxy_port
            self._server_port = server_port
            self._applier = applier
            self._stream = stream
            self._engine = engine
            self._logger = logger

            if not resuming:
                self._timeline.clear()
                self._proxy_base = self._zero_proxy_stats()
                self._server_base = self._zero_server_stats()
                self._latest_state = self._empty_state()

            self._latest_state["running"] = True
            self._latest_state["auto_cycle"] = auto_cycle
            self._latest_state["proxy_port"] = proxy_port
            self._latest_state["server_port"] = server_port
            self._latest_state["active_rules"] = applier.stats()["active_rules"]
            self._latest_state["safety_count"] = len(applier.safety_rules)
            self._initialized = True
            self._running = True

            snapshot_holder: Dict[str, List[Dict[str, Any]]] = {"packets": []}

            def _phase_now() -> str:
                if proxy is not None:
                    ext = proxy.external_phase()
                    if ext:
                        return ext
                return stream.current_phase

            def _fitness_provider():
                snap = buffer.snapshot(relabel_window=True)
                if len(snap) < 10:
                    return None
                snapshot_holder["packets"] = snap
                return create_firewall_fitness_fn(snap, bits_per_rule=BITS_PER_RULE)

            def _on_generation(gen_stats: Dict[str, Any]) -> None:
                champ = gen_stats["best_chromosome"]
                rules = decode_chromosome_to_ruleset(champ, bits_per_rule=BITS_PER_RULE)
                packets = snapshot_holder["packets"]
                score, eval_stats = evaluate_ruleset(rules, packets)
                phase = _phase_now()

                packet_count = max(1, len(packets))
                active_now = applier.stats()["active_rules"]
                active_score, _ = evaluate_ruleset(active_now, packets)

                applier.apply_rules(
                    rules,
                    generation=gen_stats["generation"],
                    fitness=score / packet_count,
                    current_active_fitness=active_score / packet_count,
                )

                export_best_rules(
                    rules,
                    output_path=self.log_dir / "best_rules.txt",
                    generation=gen_stats["generation"],
                    fitness=score,
                    traffic_phase=phase,
                )
                logger.log_generation(
                    generation=gen_stats["generation"],
                    best_fitness=score,
                    avg_fitness=gen_stats["avg_fitness"],
                    rules=rules,
                    stats=eval_stats,
                    traffic_phase=phase,
                )

                ap_stats = applier.stats()
                buf_stats = buffer.stats()
                p_stats = (
                    self._sum_counters(self._proxy_base, proxy.stats())
                    if proxy is not None
                    else self._proxy_base
                )
                s_stats = (
                    self._sum_counters(self._server_base, server.stats())
                    if server is not None
                    else self._server_base
                )

                point = {
                    "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                    "generation": gen_stats["generation"],
                    "best_fitness": round(float(score), 2),
                    "avg_fitness": round(float(gen_stats["avg_fitness"]), 2),
                    "accuracy_pct": round(
                        (
                            (eval_stats["tp"] + eval_stats["tn"])
                            / max(1, len(packets))
                        )
                        * 100.0,
                        1,
                    ),
                    "traffic_phase": phase,
                    "proxy_dropped": int(p_stats.get("dropped_total", 0)),
                    "proxy_forwarded": int(p_stats.get("forwarded_total", 0)),
                    "server_legit": int(s_stats.get("legit_received", 0)),
                    "server_leaked": int(s_stats.get("attack_received", 0)),
                    "tp": eval_stats["tp"],
                    "tn": eval_stats["tn"],
                    "fp": eval_stats["fp"],
                    "fn": eval_stats["fn"],
                }

                with self._lock:
                    self._timeline.append(point)
                    self._latest_state.update(
                        {
                            "running": self._running,
                            "traffic_phase": phase,
                            "auto_cycle": stream.auto_cycle,
                            "generation": gen_stats["generation"],
                            "best_fitness": score,
                            "avg_fitness": gen_stats["avg_fitness"],
                            "eval_stats": eval_stats,
                            "buffer_stats": buf_stats,
                            "proxy_stats": p_stats,
                            "server_stats": s_stats,
                            "applier_stats": ap_stats,
                            "best_rules": rules,
                            "active_rules": ap_stats["active_rules"],
                            "safety_count": len(applier.safety_rules),
                            "iptables_preview": translate_ruleset_to_iptables(
                                rules, safety_rules=applier.safety_rules
                            ),
                            "pf_preview": translate_ruleset_to_pf(
                                rules, safety_rules=applier.safety_rules
                            ),
                            "recent_packets": packets[-15:][::-1],
                            "hyperparams": {
                                "rules_count": rules_count,
                                "population_size": engine.population_size,
                                "mutation_rate": engine.mutation_rate,
                                "immigrant_rate": engine.immigrant_rate,
                                "min_generations_between_updates": (
                                    applier.min_generations_between_updates
                                ),
                            },
                        }
                    )

            stream.start(stop_event)
            ga_thread = threading.Thread(
                target=engine.run_continuous,
                kwargs={
                    "fitness_fn_provider": _fitness_provider,
                    "stop_event": stop_event,
                    "on_generation": _on_generation,
                    "step_delay": float(ga_cfg.get("step_delay", 0.25)),
                },
                daemon=True,
                name="dashboard-ga-loop",
            )
            ga_thread.start()
            self._ga_thread = ga_thread

    def stop(self) -> None:
        """Pauses background threads cleanly while preserving evolved state."""
        with self._lock:
            if not self._running and self._stop_event is None:
                return
            stop_event = self._stop_event
            stream = self._stream
            ga_thread = self._ga_thread
            proxy = self._proxy
            server = self._server
            self._running = False
            self._latest_state["running"] = False

        if stop_event is not None:
            stop_event.set()
        if stream is not None:
            stream.join(timeout=2.0)
        if ga_thread is not None and ga_thread.is_alive():
            ga_thread.join(timeout=2.0)
        if proxy is not None:
            proxy.join(timeout=2.0)
        if server is not None:
            server.join(timeout=2.0)

        with self._lock:
            if proxy is not None:
                self._proxy_base = self._sum_counters(self._proxy_base, proxy.stats())
                self._latest_state["proxy_stats"] = dict(self._proxy_base)
            if server is not None:
                self._server_base = self._sum_counters(self._server_base, server.stats())
                self._latest_state["server_stats"] = dict(self._server_base)
            self._proxy = None
            self._server = None
            self._proxy_port = None
            self._server_port = None
            self._stream = None
            self._stop_event = None
            self._ga_thread = None

    def reset(self, auto_cycle: bool = True) -> None:
        """Stops active threads, clears all evolved history, and restarts at Gen 0."""
        self.stop()
        with self._lock:
            self._initialized = False
            self._buffer = None
            self._engine = None
            self._applier = None
            self._timeline.clear()
            self._proxy_base = self._zero_proxy_stats()
            self._server_base = self._zero_server_stats()
            self._proxy_port = None
            self._server_port = None
            self._latest_state = self._empty_state()
        self.start(auto_cycle=auto_cycle)

    def set_auto_cycle(self, enabled: bool) -> None:
        with self._lock:
            if self._stream is not None:
                self._stream.auto_cycle = enabled
                if not enabled:
                    self._stream.set_phase("NORMAL")
            self._latest_state["auto_cycle"] = enabled

    def update_hyperparameters(
        self,
        mutation_rate: Optional[float] = None,
        immigrant_rate: Optional[float] = None,
        min_generations_between_updates: Optional[int] = None,
    ) -> None:
        with self._lock:
            hp = dict(self._latest_state.get("hyperparams", {}))
            if self._engine is not None:
                if mutation_rate is not None:
                    self._engine.mutation_rate = float(mutation_rate)
                    hp["mutation_rate"] = float(mutation_rate)
                if immigrant_rate is not None:
                    self._engine.immigrant_rate = float(immigrant_rate)
                    hp["immigrant_rate"] = float(immigrant_rate)
            if self._applier is not None and min_generations_between_updates is not None:
                self._applier.min_generations_between_updates = int(
                    min_generations_between_updates
                )
                hp["min_generations_between_updates"] = int(
                    min_generations_between_updates
                )
            self._latest_state["hyperparams"] = hp

    def trigger_attack(self, attack_type: str = "syn_flood", count: int = 180) -> int:
        """Launches an on-demand attack burst into the live Proxy or buffer."""
        with self._lock:
            proxy_port = self._proxy_port
            stream = self._stream
            buffer = self._buffer

        if proxy_port is not None:
            try:
                return send_external_attack(
                    attack_type=attack_type,
                    count=count,
                    host="127.0.0.1",
                    port=proxy_port,
                    delay=0.001,
                )
            except OSError:
                pass

        if stream is not None:
            stream.inject_burst(attack_type=attack_type, count=count)
            return count

        if buffer is not None:
            builders = {
                "syn_flood": make_syn_flood_packet,
                "port_scan": make_port_scan_packet,
                "udp_flood": make_udp_flood_packet,
            }
            builder = builders.get(
                attack_type.lower().replace("-", "_"), make_syn_flood_packet
            )
            buffer.add_packets([builder() for _ in range(count)], auto_label=True)
            return count
        return 0

    def manual_rollback(self) -> bool:
        """Rolls back the active ruleset to the last safe backup."""
        with self._lock:
            applier = self._applier
        if applier is None:
            return False
        rolled = applier.rollback()
        if rolled:
            with self._lock:
                ap_stats = applier.stats()
                self._latest_state["applier_stats"] = ap_stats
                self._latest_state["active_rules"] = ap_stats["active_rules"]
        return rolled

    def get_snapshot(self) -> Dict[str, Any]:
        """Returns a thread-safe snapshot of live metrics, rules, and timeline."""
        with self._lock:
            state = dict(self._latest_state)
            state["has_started"] = self._initialized
            if self._buffer is not None:
                state["buffer_stats"] = self._buffer.stats()
            if self._proxy is not None:
                state["proxy_stats"] = self._sum_counters(
                    self._proxy_base, self._proxy.stats()
                )
                ext = self._proxy.external_phase()
                if ext:
                    state["traffic_phase"] = ext
                elif self._stream is not None:
                    state["traffic_phase"] = self._stream.current_phase
            elif self._stream is not None:
                state["traffic_phase"] = self._stream.current_phase
            if self._server is not None:
                state["server_stats"] = self._sum_counters(
                    self._server_base, self._server.stats()
                )
            if self._applier is not None:
                ap_stats = self._applier.stats()
                state["applier_stats"] = ap_stats
                state["active_rules"] = ap_stats["active_rules"]
            state["timeline"] = list(self._timeline)
            state["best_rules"] = list(state.get("best_rules", []))
            state["active_rules"] = list(state.get("active_rules", []))
            return state


def rules_to_rows(rules: List[Rule], safety_count: int = 0) -> List[Dict[str, str]]:
    """Converts Rule objects into tabular dictionaries for Streamlit display."""
    rows: List[Dict[str, str]] = []
    for idx, rule in enumerate(rules, 1):
        role = f"🔒 Safe {idx}" if idx <= safety_count else f"Rule {idx - safety_count}"
        rows.append(
            {
                "Order": role,
                "Action": rule.action,
                "Protocol": rule.protocol,
                "Source IP": "ANY (*)" if rule.src_ip == "ANY" else rule.src_ip,
                "Dst Port": str(rule.dst_port) if rule.dst_port is not None else "ANY (*)",
                "Flags": rule.format_flags(),
            }
        )
    return rows
