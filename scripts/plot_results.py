#!/usr/bin/env python3
"""Generate all paper figures from experiment results."""

import os
import sys
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from matplotlib.ticker import MaxNLocator, AutoMinorLocator

plt.rcParams['font.family'] = 'serif'
plt.rcParams['font.serif'] = ['Times New Roman']
plt.rcParams['mathtext.fontset'] = 'stix'
plt.rcParams['font.size'] = 18
plt.rcParams['axes.labelsize'] = 22
plt.rcParams['xtick.labelsize'] = 18
plt.rcParams['ytick.labelsize'] = 18
plt.rcParams['legend.fontsize'] = 16
plt.rcParams['axes.linewidth'] = 1.0
plt.rcParams['xtick.direction'] = 'in'
plt.rcParams['ytick.direction'] = 'in'
plt.rcParams['xtick.top'] = True
plt.rcParams['ytick.right'] = True
plt.rcParams['xtick.major.size'] = 6
plt.rcParams['xtick.major.width'] = 0.8
plt.rcParams['ytick.major.size'] = 6
plt.rcParams['ytick.major.width'] = 0.8
plt.rcParams['figure.autolayout'] = True

OUT = "results/figures"
os.makedirs(OUT, exist_ok=True)

# ── Fig 7(a-d): Boxplots from exp_boxplots ──

def plot_boxplot(csv_file, x_label, output_file):
    path = os.path.join("data_raw", csv_file)
    if not os.path.exists(path):
        print(f"  SKIP {csv_file} (not found)")
        return
    df = pd.read_csv(path)
    fig, ax = plt.subplots(figsize=(6.5, 5))

    box_fill = '#004a99'
    flier = dict(marker='o', markerfacecolor='none', markeredgecolor='#404040',
                 markersize=3.5, markeredgewidth=0.6, alpha=0.8)

    sns.boxplot(x='x_metric', y='time_ms', data=df, ax=ax, width=0.6,
                linewidth=1.0,
                boxprops=dict(facecolor=box_fill, alpha=0.9, edgecolor='black', linewidth=1.0),
                medianprops=dict(color='#d62728', linewidth=1.5),
                whiskerprops=dict(color='black', linewidth=1.0),
                capprops=dict(color='black', linewidth=1.0),
                flierprops=flier, patch_artist=True)

    ax.yaxis.set_major_locator(MaxNLocator(nbins=5, integer=True))
    ax.yaxis.set_minor_locator(AutoMinorLocator(2))
    ax.set_xlabel(x_label, labelpad=10)
    ax.set_ylabel("Runtime (ms)", labelpad=10)
    ax.grid(True, which='major', axis='y', linestyle='--', linewidth=0.6, alpha=0.5)
    ax.set_axisbelow(True)

    dest = os.path.join(OUT, output_file)
    plt.savefig(dest, format='pdf', dpi=600)
    plt.close()
    print(f"  {output_file}")

print("Fig 7(a-d): Boxplots")
plot_boxplot("exp_issuance.csv", "Number of Attributes", "fig7a_issuance.pdf")
plot_boxplot("exp_proof.csv", "Number of Attributes", "fig7b_proof_gen.pdf")
plot_boxplot("exp_verify.csv", "Number of Attributes", "fig7c_verification.pdf")
plot_boxplot("exp_revocation.csv", "Revocation List Size", "fig7d_revocation.pdf")

# ── Fig 7(e): Revocation Scale (E7) ──

print("Fig 7(e): Revocation scale")
e7_path = "results/e7_revocation_scale/scale.csv"
if os.path.exists(e7_path):
    df = pd.read_csv(e7_path)
    grouped = df.groupby("revocation_size")["mandate_gen_ms"].agg(["mean", "std"]).reset_index()

    fig, ax = plt.subplots(figsize=(6.5, 5))
    ax.errorbar(grouped["revocation_size"], grouped["mean"], yerr=grouped["std"],
                fmt='o-', color='#004a99', capsize=4, linewidth=1.5, markersize=5)
    ax.set_xscale('log')
    ax.set_xlabel("Revocation List Size", labelpad=10)
    ax.set_ylabel("Mandate Generation (ms)", labelpad=10)
    ax.grid(True, which='major', axis='y', linestyle='--', linewidth=0.6, alpha=0.5)
    ax.set_axisbelow(True)

    dest = os.path.join(OUT, "fig7e_revocation_scale.pdf")
    plt.savefig(dest, format='pdf', dpi=600)
    plt.close()
    print(f"  fig7e_revocation_scale.pdf")
else:
    print(f"  SKIP (run E7 first)")

# ── Table 1 chart: E8 Baseline Comparison ──

print("Table 1: Baseline comparison")
e8_path = "results/e8_baselines/comparison.csv"
if os.path.exists(e8_path):
    df = pd.read_csv(e8_path)
    prove_ops = df[df["operation"].isin(["prove", "sign"])]

    fig, ax = plt.subplots(figsize=(7, 5))
    colors = ['#cccccc', '#888888', '#4a90d9', '#004a99']
    bars = ax.bar(prove_ops["scheme"], prove_ops["avg_ms"], color=colors, edgecolor='black', linewidth=0.8)
    ax.set_ylabel("Prove / Sign Time (ms)", labelpad=10)
    ax.set_xlabel("Scheme", labelpad=10)
    ax.grid(True, which='major', axis='y', linestyle='--', linewidth=0.6, alpha=0.5)
    ax.set_axisbelow(True)

    for bar, row in zip(bars, prove_ops.itertuples()):
        features = []
        if row.privacy: features.append("P")
        if row.intent_binding: features.append("I")
        if row.rate_limit: features.append("R")
        if row.audit: features.append("A")
        if row.revocation: features.append("V")
        label = ",".join(features) if features else "-"
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.1,
                label, ha='center', va='bottom', fontsize=11)

    dest = os.path.join(OUT, "table1_comparison.pdf")
    plt.savefig(dest, format='pdf', dpi=600)
    plt.close()
    print(f"  table1_comparison.pdf")
else:
    print(f"  SKIP (run E8 first)")

print(f"\nAll figures saved to {OUT}/")
