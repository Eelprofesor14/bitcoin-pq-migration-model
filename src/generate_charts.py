"""Chart Generator for Bitcoin Post-Quantum Migration Model (v2.1).

MIT License - Copyright (c) 2026 Santiago Zazo

Generates three publication-grade PNG charts under docs/charts/:
  1. throughput_comparison.png  (TPS across all 8 schemes)
  2. migration_timeline.png     (30M UTXO migration days @ 100% and 25% block share)
  3. mempool_risk.png           (T_confirm Poisson survival curve vs 2022-2026 T_Shor bounds)
"""

from __future__ import annotations

import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from src.block_weight_model import evaluate_all_schemes
from src.mempool_risk import MEAN_BLOCK_TIME_MIN, QUANTUM_ESTIMATES, prob_block_slower_than

CHARTS_DIR = Path(__file__).resolve().parent.parent / "docs" / "charts"


def _apply_style() -> None:
    plt.rcParams.update({
        "figure.facecolor": "#0F172A",
        "axes.facecolor": "#1E293B",
        "axes.edgecolor": "#475569",
        "axes.labelcolor": "#E2E8F0",
        "text.color": "#F8FAFC",
        "xtick.color": "#CBD5E1",
        "ytick.color": "#CBD5E1",
        "grid.color": "#334155",
        "grid.alpha": 0.6,
        "font.size": 10,
    })


def generate_throughput_chart(out_dir: Path = CHARTS_DIR) -> Path:
    _apply_style()
    metrics = evaluate_all_schemes()
    names = [m.name for m in metrics]
    tps_vals = [m.tps for m in metrics]
    colors = [
        "#38BDF8" if m.key == "p2tr_schnorr"
        else "#10B981" if m.key == "pq_commit_stark_60kb"
        else "#22D3EE" if m.key == "shrincs_stateful"
        else "#F59E0B" if "falcon" in m.key or "ml_dsa_44" in m.key
        else "#EF4444"
        for m in metrics
    ]

    fig, ax = plt.subplots(figsize=(10.5, 5.4), dpi=160)
    y_pos = np.arange(len(names))
    bars = ax.barh(y_pos, tps_vals, color=colors, height=0.62, edgecolor="none")
    ax.invert_yaxis()
    ax.set_yticks(y_pos)
    ax.set_yticklabels(names, fontweight="bold")
    ax.set_xlabel("Throughput Ceiling (Transactions / Second, 1-in / 2-out, 4M WU Block)")
    ax.set_title("Bitcoin Post-Quantum Throughput Comparison (8 Schemes, v2.1)", fontsize=13, fontweight="bold", pad=12)
    ax.grid(axis="x", linestyle="--")
    ax.set_xlim(0, max(tps_vals) * 1.22)

    for bar, m in zip(bars, metrics):
        pct_str = "baseline" if m.key == "p2tr_schnorr" else f"{m.tps_change_pct:+.1f}%"
        ax.text(
            bar.get_width() + 0.18,
            bar.get_y() + bar.get_height() / 2,
            f"{m.tps:.2f} TPS ({pct_str})",
            va="center",
            fontsize=9,
            color="#F8FAFC",
            fontweight="bold",
        )

    out_path = out_dir / "throughput_comparison.png"
    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)
    return out_path


def generate_migration_timeline_chart(out_dir: Path = CHARTS_DIR) -> Path:
    _apply_style()
    metrics = evaluate_all_schemes()
    names = [m.name for m in metrics]
    d100 = [m.days_100pct_30m for m in metrics]
    d25 = [m.days_25pct_30m for m in metrics]

    fig, ax = plt.subplots(figsize=(10.8, 5.6), dpi=160)
    y = np.arange(len(names))
    h = 0.36
    b1 = ax.barh(y - h / 2, d100, height=h, color="#38BDF8", label="100% Block Space")
    b2 = ax.barh(y + h / 2, d25, height=h, color="#F59E0B", label="25% Block Space (Realistic)")
    ax.invert_yaxis()
    ax.set_yticks(y)
    ax.set_yticklabels(names, fontweight="bold")
    ax.set_xlabel("Days Required to Migrate 30,000,000 Exposed UTXOs (10-in / 1-out)")
    ax.set_title("30M UTXO Post-Quantum Migration Queue Duration (v2.1)", fontsize=13, fontweight="bold", pad=12)
    ax.grid(axis="x", linestyle="--")
    ax.set_xlim(0, max(d25) * 1.18)
    ax.legend(loc="lower right", frameon=True, facecolor="#0F172A", edgecolor="#475569")

    for bar in b1:
        ax.text(bar.get_width() + 18, bar.get_y() + bar.get_height() / 2, f"{bar.get_width():.1f} d", va="center", fontsize=8.5, color="#BAE6FD")
    for bar in b2:
        ax.text(bar.get_width() + 18, bar.get_y() + bar.get_height() / 2, f"{bar.get_width():.1f} d", va="center", fontsize=8.5, color="#FDE68A")

    out_path = out_dir / "migration_timeline.png"
    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)
    return out_path


def generate_mempool_risk_chart(out_dir: Path = CHARTS_DIR) -> Path:
    _apply_style()
    t_vals = np.linspace(0, 90, 300)
    probs = [prob_block_slower_than(float(t), MEAN_BLOCK_TIME_MIN) * 100.0 for t in t_vals]

    fig, ax = plt.subplots(figsize=(10.2, 5.2), dpi=160)
    ax.plot(t_vals, probs, color="#38BDF8", linewidth=2.6, label="P(T_confirm > t) = exp(-t / 10 min)")
    ax.fill_between(t_vals, probs, color="#38BDF8", alpha=0.14)

    # Mark mean 10-minute block time
    ax.axvline(MEAN_BLOCK_TIME_MIN, color="#94A3B8", linestyle=":", linewidth=1.6, label="Mean Block Time (10 min)")

    # Plot key 2022-2026 fast-clock Shor bounds within 0-90 min window
    markers = [
        (9.0, "#EF4444", "Google Quantum AI (Mar 2026)\nT_Shor ~9 min (40.7% tx exposed)"),
        (60.0, "#F59E0B", "Webber et al. (2022)\nT_Shor ~60 min (0.25% tx exposed)"),
        (65.0, "#A78BFA", "Alice & Bob (Oct 2026)\nT_Shor ~65 min (0.15% tx exposed)"),
    ]
    for idx, (t_m, col, txt) in enumerate(markers):
        p = prob_block_slower_than(t_m, MEAN_BLOCK_TIME_MIN) * 100.0
        ax.scatter([t_m], [p], color=col, s=75, zorder=5)
        y_off = 14 if idx == 0 else (20 + idx * 14)
        x_off = t_m + 3.0 if idx == 0 else t_m - 28.0
        ax.annotate(
            txt,
            xy=(t_m, p),
            xytext=(x_off, min(88, p + y_off)),
            color=col,
            fontsize=8.8,
            fontweight="bold",
            arrowprops={"arrowstyle": "->", "color": col, "lw": 1.3},
        )

    ax.set_xlabel("Quantum Attack Time T_Shor (Minutes)")
    ax.set_ylabel("Share of Unconfirmed Transactions Exposed (%)")
    ax.set_title("Bitcoin Mempool Exposure Inequality: T_confirm vs T_Shor (v2.1)", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlim(0, 90)
    ax.set_ylim(0, 102)
    ax.grid(True, linestyle="--")
    ax.legend(loc="upper right", frameon=True, facecolor="#0F172A", edgecolor="#475569")

    out_path = out_dir / "mempool_risk.png"
    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)
    return out_path


def generate_all(out_dir: Path = CHARTS_DIR) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    return [
        generate_throughput_chart(out_dir),
        generate_migration_timeline_chart(out_dir),
        generate_mempool_risk_chart(out_dir),
    ]


if __name__ == "__main__":
    paths = generate_all()
    for p in paths:
        print(f"Generated: {p}")
