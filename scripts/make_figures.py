"""All manuscript figures from results/ (PDF + 300 dpi PNG).

Colours: Okabe-Ito palette; every series also differs by hatch or marker so the
figures read in grayscale.
"""

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

BUILD = Path(__file__).resolve().parents[1]
RESULTS = BUILD / "results"
FIGURES = BUILD / "manuscript" / "figures"
OKABE = ["#E69F00", "#56B4E9", "#009E73", "#F0E442", "#0072B2", "#D55E00", "#CC79A7", "#000000"]
HATCH = ["", "//", "..", "xx", "\\\\", "++", "oo", "--"]
plt.rcParams.update({"font.size": 9, "font.family": "DejaVu Sans", "axes.spines.top": False,
                     "axes.spines.right": False, "pdf.fonttype": 42, "ps.fonttype": 42})


def save(fig, name):
    FIGURES.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES / f"{name}.pdf", bbox_inches="tight")
    fig.savefig(FIGURES / f"{name}.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def fig_pipeline():
    fig, ax = plt.subplots(figsize=(7.0, 2.9))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.2)
    ax.axis("off")

    def box(x, y, w, h, text, colour):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.05", fc=colour, ec="black", lw=0.8))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=6.3)

    def arrow(x1, y1, x2, y2):
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="->", lw=0.9))

    box(0.1, 2.6, 2.1, 1.3, "Hugging Face Hub API\ncensus of all public\nmodel repositories", "#ffffff")
    box(0.1, 0.4, 2.1, 1.3, "Docker Hub ML\ncategory (top 1,000)\n+ 10 framework repos", "#ffffff")
    box(2.8, 3.0, 2.3, 0.9, "File-name rules\n(signature, checksum)", OKABE[1] + "55")
    box(2.8, 1.95, 2.3, 0.85, "Content check of every\nsignature candidate", OKABE[1] + "55")
    box(2.8, 0.4, 2.3, 1.3, "Stream each layer\nby digest: version strings,\nGo build info, Rust crates,\nPQ group names", OKABE[2] + "55")
    box(5.7, 2.6, 2.0, 1.3, "Provenance level\nR0-R3 per model", OKABE[0] + "55")
    box(5.7, 0.4, 2.0, 1.3, "Transport level\nT0-T3 per image", OKABE[0] + "55")
    box(8.2, 1.5, 1.7, 1.3, "Discussion:\nMosca illustration\n(GRI 2025 survey)", OKABE[6] + "55")
    box(5.7, 1.85, 2.0, 0.6, "Planted tests, blind\naudit, local TLS lab", OKABE[3] + "88")
    arrow(2.2, 3.4, 2.8, 3.45)
    arrow(3.95, 3.0, 3.95, 2.8)
    arrow(2.2, 1.05, 2.8, 1.05)
    arrow(5.1, 2.4, 5.7, 3.1)
    arrow(5.1, 1.05, 5.7, 1.05)
    arrow(7.7, 3.2, 8.2, 2.5)
    arrow(7.7, 1.0, 8.2, 1.8)
    arrow(5.7, 2.25, 5.12, 2.3)
    arrow(5.7, 1.95, 5.12, 1.5)
    box(8.2, 0.15, 1.7, 1.05, "Every final hf_xet\nrelease (PyPI):\nloopback TLS lab", OKABE[3] + "88")
    arrow(8.2, 0.6, 7.7, 0.7)
    save(fig, "fig1_pipeline")


def fig_hf_tiers():
    tiers = pd.read_csv(RESULTS / "hf_by_download_tier.csv")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.7))
    x = np.arange(len(tiers))
    shares = tiers.signed_share * 100
    low = (tiers.signed_share - tiers.signed_share_wilson_low) * 100
    high = (tiers.signed_share_wilson_high - tiers.signed_share) * 100
    ax1.bar(x, shares, color=OKABE[4], hatch="//", edgecolor="black", lw=0.5)
    ax1.errorbar(x, shares, yerr=[low, high], fmt="none", ecolor="black", capsize=2, lw=0.8)
    ax1.set_xticks(x, tiers.tier, rotation=30)
    ax1.set_xlabel("30-day downloads")
    ax1.set_ylabel("Repositories with a\nsignature artefact (%)")
    ax1.set_title("(a) Share with a signature artefact", fontsize=9)
    checksum = tiers.checksum / tiers.repos * 100
    ax2.plot(x, checksum, marker="s", color=OKABE[5], label="checksum manifest (R1+)", ls="--")
    ax2.plot(x, shares, marker="o", color=OKABE[4], label="signature artefact (R2+)")
    ax2.set_yscale("log")
    ax2.set_xticks(x, tiers.tier, rotation=30)
    ax2.set_xlabel("30-day downloads")
    ax2.set_ylabel("Repositories (%, log scale)")
    ax2.set_title("(b) Publisher cryptography", fontsize=9)
    ax2.legend(frameon=False, fontsize=7)
    fig.tight_layout()
    save(fig, "fig2_hf_tiers")


def fig_hf_algorithms():
    algorithms = pd.read_csv(RESULTS / "hf_signature_algorithms.csv", index_col=0).sort_values("files")
    authors = pd.read_csv(RESULTS / "hf_signing_top_authors.csv", index_col=0)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.6), gridspec_kw={"width_ratios": [1.2, 1]})
    y = np.arange(len(algorithms))
    ax1.barh(y, algorithms.files, color=OKABE[1], edgecolor="black", lw=0.5, hatch="..")
    ax1.set_xscale("log")
    ax1.set_xlim(100, 30000)
    ax1.xaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
    ax1.set_yticks(y, algorithms.index, fontsize=7)
    ax1.set_xlabel("Signature-artefact files (log)")
    for position, (files, repos) in enumerate(zip(algorithms.files, algorithms.repos)):
        ax1.text(files * 1.1, position, f"{files} files / {repos} repos", va="center", fontsize=6.5)
    ax1.set_title("(a) Signature algorithm", fontsize=9)
    top = authors.head(8)
    signed_total = json.loads((RESULTS / "hf_numbers.json").read_text())["confirmed_signature_repos"]
    rest = signed_total - top.repos.sum()
    labels = [f"account {i + 1}" for i in range(len(top))] + ["all other"]
    values = list(top.repos) + [rest]
    ax2.bar(range(len(values)), values, color=OKABE[2], edgecolor="black", lw=0.5, hatch="//")
    ax2.set_xticks(range(len(values)), labels, rotation=60, fontsize=7)
    ax2.set_yscale("log")
    ax2.set_ylabel("Repositories with an artefact (log)")
    ax2.set_title("(b) Concentration by account", fontsize=9)
    fig.tight_layout()
    save(fig, "fig3_hf_signatures")


def fig_image_levels():
    numbers = json.loads((RESULTS / "image_numbers.json").read_text())
    strata = pd.DataFrame(numbers["frameA_strata"])
    families = pd.DataFrame(numbers["instance_family_status"])
    pivot = families.pivot(index="family", columns="status", values="n").fillna(0)
    statuses = [s for s in ("default-hybrid", "compiled-in", "draft-hybrid", "none") if s in pivot.columns]
    pivot = pivot[statuses]
    pivot = pivot.loc[pivot.sum(axis=1).sort_values().index]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.8), gridspec_kw={"width_ratios": [0.8, 1.2]})
    levels = ["T0", "T1", "T2", "T3"]
    bottom = np.zeros(len(strata))
    for index, level in enumerate(levels):
        values = strata[f"{level}_share"].fillna(0).values * 100
        ax1.bar(strata.stratum, values, bottom=bottom, color=OKABE[index], hatch=HATCH[index], edgecolor="black",
                lw=0.5, label=level)
        bottom += values
    ax1.set_ylabel("Images (%)")
    ax1.set_xticks(range(len(strata)), [f"{s}\n(n={n})" for s, n in zip(strata.stratum, strata.scanned)])
    ax1.legend(frameon=False, fontsize=7, ncol=2, loc="upper center", bbox_to_anchor=(0.5, -0.22))
    ax1.set_title("(a) Transport level", fontsize=9)
    left = np.zeros(len(pivot))
    for index, status in enumerate(statuses):
        ax2.barh(pivot.index, pivot[status], left=left, color=OKABE[[2, 3, 6, 7][index]], hatch=HATCH[index + 1],
                 edgecolor="black", lw=0.5, label=status, alpha=0.9 if index < 3 else 0.35)
        left += pivot[status].values
    ax2.set_xlabel("TLS stack instances")
    ax2.legend(frameon=False, fontsize=7)
    ax2.set_title("(b) Instances by library and status", fontsize=9)
    fig.tight_layout()
    save(fig, "fig4_image_levels")


def fig_frame_b():
    periods = pd.read_csv(RESULTS / "image_frameB.csv").sort_values("period")
    fig, ax = plt.subplots(figsize=(5.0, 2.6))
    x = np.arange(len(periods))
    ax.plot(x, periods.system_default_hybrid / periods.system_known * 100, marker="o", color=OKABE[4],
            label="system OpenSSL >= 3.5")
    ax.plot(x, periods.python_default_hybrid / periods.python_known * 100, marker="s", ls="--", color=OKABE[5],
            label="OpenSSL used by Python ssl")
    ax.plot(x, periods.any_default_hybrid / periods.images * 100, marker="^", ls=":", color=OKABE[2],
            label="any default-hybrid stack")
    ax.set_xticks(x, [f"{p}\n(n={n})" for p, n in zip(periods.period, periods.images)], fontsize=7)
    ax.set_ylabel("Images (%)")
    ax.set_ylim(-3, 103)
    ax.axvline(x=list(periods.period).index("2025H1") if "2025H1" in list(periods.period) else 2, color="grey",
               lw=0.6, ls="-.")
    ax.text(list(periods.period).index("2025H1") + 0.05 if "2025H1" in list(periods.period) else 2.05, 96,
            "OpenSSL 3.5.0, Go 1.24", fontsize=6.5, color="grey")
    ax.legend(frameon=False, fontsize=7, loc="upper left", bbox_to_anchor=(0.0, 0.92))
    fig.tight_layout()
    save(fig, "fig5_frame_b")


def fig_mosca():
    grid = pd.read_csv(RESULTS / "mosca_grid.csv")
    columns = [c for c in grid.columns if c.startswith("E_z")]
    data = grid[columns].values
    fig, ax = plt.subplots(figsize=(5.6, 2.4))
    image = ax.imshow(data, cmap="Greys", vmin=0, vmax=max(1.0, data.max()), aspect="auto")
    for i in range(data.shape[0]):
        for j in range(data.shape[1]):
            ax.text(j, i, f"{data[i, j]:.1f}", ha="center", va="center", fontsize=7.5,
                    color="white" if data[i, j] > data.max() * 0.6 else "black")
    ax.set_xticks(range(len(columns)), [f"z = {c[3:]} y" for c in columns])
    ax.set_yticks(range(len(grid)), grid.asset, fontsize=7)
    fig.colorbar(image, ax=ax, label="Exposure E (years)")
    fig.tight_layout()
    save(fig, "fig6_mosca")


def main():
    fig_pipeline()
    for function in (fig_hf_tiers, fig_hf_algorithms, fig_image_levels, fig_frame_b):
        try:
            function()
        except FileNotFoundError as error:
            print("skipped", function.__name__, error)
    print(sorted(p.name for p in FIGURES.iterdir()))


if __name__ == "__main__":
    main()
