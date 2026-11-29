from pathlib import Path
from typing import Final, TypedDict

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.axes import Axes
from pathlib import Path
import argparse
import sys
from kneed import KneeLocator

class ReferencePoint(TypedDict):
    budget: float
    coverage: float
    text: str
    text_position: tuple[float, float]

def kneedle_saturation_point(
    summary: pd.DataFrame,
    sensitivity: float = 1.0,
) -> tuple[float | None, float | None]:
    """
    Detect the diminishing-returns point of the mean hybrid objective curve.

    Returns
    -------
    tuple:
        Diminishing-returns budget in millions and coverage percentage.
        Returns (None, None) if no knee is detected.
    """

    data = (
        summary[["budget_million", "objective_mean"]]
        .dropna()
        .sort_values("budget_million")
        .drop_duplicates(subset="budget_million")
    )

    x = data["budget_million"].to_numpy(dtype=float)
    y = data["objective_mean"].to_numpy(dtype=float)

    if len(x) < 3:
        return None, None

    kneedle = KneeLocator(
        x=x,
        y=y,
        S=sensitivity,
        curve="concave",
        direction="increasing",
        interp_method="interp1d",
        online=False,
    )

    knee_budget = (
        float(kneedle.knee)
        if kneedle.knee is not None
        else None
    )

    knee_coverage = (
        float(kneedle.knee_y)
        if kneedle.knee_y is not None
        else None
    )

    return knee_budget, knee_coverage


def first_budget_reaching_threshold(
    summary: pd.DataFrame,
    coverage_column: str,
    threshold: float = 100.0,
    tolerance: float = 1e-6,
) -> tuple[float | None, float | None]:
    """
    Return the first budget reaching the requested coverage threshold.
    """

    candidates = summary.loc[
        summary[coverage_column] >= threshold - tolerance,
        ["budget_million", coverage_column],
    ].sort_values("budget_million")

    if candidates.empty:
        return None, None

    first_row = candidates.iloc[0]

    return (
        float(first_row["budget_million"]),
        float(first_row[coverage_column]),
    )

def build_reference_points(
    summary: pd.DataFrame,
    sensitivity: float = 1.0,
) -> list[ReferencePoint]:
    
    """Build dynamic annotations for the figure."""

    reference_points: list[ReferencePoint] = []

    technique_full_budget, technique_full_coverage = (
        first_budget_reaching_threshold(
            summary=summary,
            coverage_column="technique_mean",
            threshold=100.0,
        )
    )

    objective_full_budget, objective_full_coverage = (
        first_budget_reaching_threshold(
            summary=summary,
            coverage_column="objective_mean",
            threshold=100.0,
        )
    )

    knee_budget, knee_coverage = kneedle_saturation_point(
        summary=summary,
        sensitivity=sensitivity,
    )

    if (
        technique_full_budget is not None
        and technique_full_coverage is not None
    ):
        reference_points.append(
            ReferencePoint(
                budget=technique_full_budget,
                coverage=technique_full_coverage,
                text=(
                    "100% techniques\n"
                    f"€{technique_full_budget:.2f}M"
                ),
                text_position=(
                    technique_full_budget + 0.15,
                    84.0,
                ),
            )
        )

    if knee_budget is not None and knee_coverage is not None:
        reference_points.append(
            ReferencePoint(
                budget=knee_budget,
                coverage=knee_coverage,
                text=(
                    "Diminishing-returns point\n"
                    f"€{knee_budget:.2f}M, "
                    f"{knee_coverage:.1f}%"
                ),
                text_position=(
                    max(0.05, knee_budget + 0.15),
                    max(8.0, knee_coverage - 18.0),
                ),
            )
        )

    if (
        objective_full_budget is not None
        and objective_full_coverage is not None
    ):
        reference_points.append(
            ReferencePoint(
                budget=objective_full_budget,
                coverage=objective_full_coverage,
                text=(
                    "100% objective\n"
                    f"€{objective_full_budget:.2f}M"
                ),
                text_position=(
                    max(0.05, objective_full_budget - 0.85),
                    80.0,
                ),
            )
        )

    return reference_points

# ================================================================
# Configuration
# ================================================================

parser = argparse.ArgumentParser()
parser.add_argument(
    "--csv",
    type=Path,
    required=True,
    help="Input batch_experiments.csv"
)

parser.add_argument(
    "--output-dir",
    type=Path,
    required=True,
    help="Directory where figures will be generated"
)

parser.add_argument(
    "--algorithm",
    choices=["greedy", "milp"],
    required=True
)

args = parser.parse_args()

CSV_FILE   = args.csv
OUTPUT_DIR = args.output_dir
ALGORITHM  = args.algorithm

csv_path = str(CSV_FILE).lower()

output_path = str(OUTPUT_DIR).lower()

if ALGORITHM not in csv_path:
    sys.exit(
        f"Error: algorithm '{ALGORITHM}' does not match CSV path:\n"
        f"  {CSV_FILE}"
    )

if ALGORITHM not in output_path:
    sys.exit(
        f"Error: algorithm '{ALGORITHM}' does not match output directory:\n"
        f"  {OUTPUT_DIR}"
    )

SCENARIO: Final = "RANSOMWARE"
COST_SCENARIO: Final = "avg"
COVERAGE_MODE: Final = "hybrid"

MODEL_LABELS: Final[dict[str, str]] = {
    "minilm": "MiniLM",
    "attack_bert": "AttackBERT",
}

METRICS: Final[dict[str, str]] = {
    "task_coverage_pct": "Task coverage",
    "weighted_task_coverage_pct": "Weighted task coverage",
    "technique_coverage_pct": "Technique coverage",
    "objective_coverage_pct": "Hybrid coverage",
}

MARKERS: Final[dict[str, str]] = {
    "task_coverage_pct": "D",
    "weighted_task_coverage_pct": "o",
    "technique_coverage_pct": "s",
    "objective_coverage_pct": "^",
}


# ================================================================
# Data loading and validation
# ================================================================

def load_experiments(csv_file: Path) -> pd.DataFrame:
    """Load and validate the batch experiment CSV."""

    if not csv_file.exists():
        raise FileNotFoundError(
            f"CSV file not found: {csv_file.resolve()}"
        )

    df = pd.read_csv(csv_file)

    required_columns = {
        "year",
        "variant",
        "model",
        "scenario",
        "status",
        "algorithm",
        "cost_scenario",
        "coverage_mode",
        "budget",
        "weighted_task_coverage_pct",
        "technique_coverage_pct",
        "objective_coverage_pct",
        "task_coverage_pct",
    }

    missing_columns = required_columns - set(df.columns)

    if missing_columns:
        raise ValueError(
            "The CSV is missing the following columns: "
            f"{sorted(missing_columns)}"
        )

    numeric_columns = [
        "year",
        "budget",
        "weighted_task_coverage_pct",
        "technique_coverage_pct",
        "objective_coverage_pct",
        "task_coverage_pct",
    ]

    for column in numeric_columns:
        df[column] = pd.to_numeric(df[column], errors="coerce")

    return df


def filter_experiments(df: pd.DataFrame,   
                       year: int | None = None,) -> pd.DataFrame:
    """Keep only the experiments used in the paper figures."""

    filtered = df.loc[
        (df["status"].str.lower() == "ok")
        & (df["scenario"].str.upper() == SCENARIO)
        & (df["algorithm"].str.lower() == ALGORITHM)
        & (df["cost_scenario"].str.lower() == COST_SCENARIO)
        & (df["coverage_mode"].str.lower() == COVERAGE_MODE)
        & (df["model"].isin(MODEL_LABELS))
    ].copy()

    if year is not None:
        filtered = filtered.loc[filtered["year"] == year]

    filtered = filtered.dropna(
        subset=[
            "year",
            "budget",
            "weighted_task_coverage_pct",
            "technique_coverage_pct",
            "objective_coverage_pct",
            "task_coverage_pct",
        ]
    )

    if filtered.empty:
        raise ValueError(
            "No experiments matched the selected filters."
        )

    filtered["budget_million"] = filtered["budget"] / 1_000_000

    return filtered


# ================================================================
# Summary calculation
# ================================================================

def calculate_summary(
    df: pd.DataFrame,
    model: str,
) -> pd.DataFrame:
    """
    Calculate mean and sample SD for each metric and budget.

    The aggregation combines the available years and variants.
    For the supplied CSV, each budget normally contains:

        2 years × 3 variants = 6 observations
    """

    model_df = df.loc[df["model"] == model].copy()

    if model_df.empty:
        raise ValueError(f"No data found for model: {model}")

    summary = (
        model_df.groupby("budget_million", as_index=False)
        .agg(
            task_mean=(
                "task_coverage_pct",
                "mean",
            ),
            task_sd=(
                "task_coverage_pct",
                "std",
            ),
            weighted_task_mean=(
                "weighted_task_coverage_pct",
                "mean",
            ),
            weighted_task_sd=(
                "weighted_task_coverage_pct",
                "std",
            ),
            technique_mean=(
                "technique_coverage_pct",
                "mean",
            ),
            technique_sd=(
                "technique_coverage_pct",
                "std",
            ),
            objective_mean=(
                "objective_coverage_pct",
                "mean",
            ),
            objective_sd=(
                "objective_coverage_pct",
                "std",
            ),
            observations=(
                "objective_coverage_pct",
                "count",
            ),
        )
        .sort_values("budget_million")
    )

    # A group with one observation has NaN SD.
    summary = summary.fillna(0.0)

    return summary


# ================================================================
# Plotting
# ================================================================

def add_metric_curve(
    ax: Axes,
    summary: pd.DataFrame,
    mean_column: str,
    sd_column: str,
    label: str,
    marker: str,
) -> None:
    """Add one mean curve and its ±SD band."""

    x = summary["budget_million"].to_numpy(dtype=float)
    mean = summary[mean_column].to_numpy(dtype=float)
    sd = summary[sd_column].to_numpy(dtype=float)

    # Keep uncertainty bands within the valid coverage range.
    lower = np.clip(mean - sd, 0, 100)
    upper = np.clip(mean + sd, 0, 100)

    line = ax.plot(
        x,
        mean,
        marker=marker,
        markersize=4,
        linewidth=2.2,
        label=label,
    )[0]

    ax.fill_between(
        x,
        lower,
        upper,
        color=line.get_color(),
        alpha=0.16,
        linewidth=0,
    )

def plot_model(
    summary: pd.DataFrame,
    model: str,
    output_dir: Path,
    reference_points: list[ReferencePoint],
    year: int | None = None,
) -> None:
    """Create the three-metric figure for one embedding model."""

    model_label = MODEL_LABELS[model]

    fig, ax = plt.subplots(figsize=(10.5, 6.4))

    add_metric_curve(
        ax=ax,
        summary=summary,
        mean_column="weighted_task_mean",
        sd_column="weighted_task_sd",
        label="Weighted task coverage",
        marker=MARKERS["weighted_task_coverage_pct"],
    )

    add_metric_curve(
        ax=ax,
        summary=summary,
        mean_column="technique_mean",
        sd_column="technique_sd",
        label="Technique coverage",
        marker=MARKERS["technique_coverage_pct"],
    )

    add_metric_curve(
        ax=ax,
        summary=summary,
        mean_column="objective_mean",
        sd_column="objective_sd",
        label="Hybrid  coverage",
        marker=MARKERS["objective_coverage_pct"],
    )

    add_metric_curve(
        ax=ax,
        summary=summary,
        mean_column="task_mean",
        sd_column="task_sd",
        label="Task coverage",
        marker=MARKERS["task_coverage_pct"],
    )

    if year is not None:
        ax.set_title(
            f"{model_label}: coverage versus threat budget\n"
            f"Mean ± SD across {year} year and variants A–C"
        )
    else:
        ax.set_title(
            f"{model_label}: coverage versus threat budget\n"
            "Mean ± SD across years 2024–2025 and variants A–C"
        )
   

    ax.set_xlabel("Threat budget ($ million)")
    ax.set_ylabel("Coverage (%)")

    maximum_budget = float(summary["budget_million"].max())

    ax.set_xlim(0, maximum_budget + 0.05)
    ax.set_ylim(0, 104)

    ax.set_xticks(np.arange(0, maximum_budget + 0.5, 0.5))
    ax.set_yticks(np.arange(0, 101, 10))

    ax.grid(
        axis="y",
        linewidth=0.7,
        alpha=0.3,
    )

    ax.legend(
        loc="lower right",
        frameon=True,
    )

    
    for point in reference_points:
        budget = point["budget"]
        coverage = point["coverage"]
        text = point["text"]
        text_position = point["text_position"]

        ax.axvline(
            budget,
            linestyle="--",
            linewidth=1,
            alpha=0.7,
        )

        ax.scatter(
            [budget],
            [coverage],
            s=55,
            zorder=5,
        )

        ax.annotate(
            text,
            xy=(budget, coverage),
            xytext=text_position,
            arrowprops={
                "arrowstyle": "->",
                "connectionstyle": "arc3,rad=0.08",
            },
            fontsize=9,
        )


    fig.tight_layout()

    output_dir.mkdir(parents=True, exist_ok=True)

    base_name = (
        "minilm_coverage_mean_sd"
        if model == "minilm"
        else "attackbert_coverage_mean_sd"
    )
    if year is not None:
        png_file = output_dir / f"{base_name}_{year}.png"
        pdf_file = output_dir / f"{base_name}_{year}.pdf"
        summary_file = output_dir / f"{base_name}_{year}.csv"
    else:
        png_file = output_dir / f"{base_name}_2024-2025.png"
        pdf_file = output_dir / f"{base_name}_2024-2025.pdf"
        summary_file = output_dir / f"{base_name}_2024-2025.csv"

    # str() avoids strict Pylance complaints with Path and savefig.
    fig.savefig(
        str(png_file),
        dpi=300,
        bbox_inches="tight",
    )

    fig.savefig(
        str(pdf_file),
        bbox_inches="tight",
    )

    summary.to_csv(
        str(summary_file),
        index=False,
    )

    plt.show()
    plt.close(fig)


# ================================================================
# Main
# ================================================================

def main(year=None) -> None:
    df = load_experiments(CSV_FILE)
    filtered = filter_experiments(df, year=year)

    print("Experiments used:")
    print(
        filtered.groupby(["model", "year", "variant"])
        .size()
        .to_string()
    )

    for model in ("minilm", "attack_bert"):
        summary = calculate_summary(
            df=filtered,
            model=model,
        )

        reference_points = build_reference_points(
            summary=summary,
            sensitivity=1.0,
        )

        knee_budget, knee_coverage = kneedle_saturation_point(
            summary=summary,
            sensitivity=1.0,
        )

        model_label = MODEL_LABELS[model]

        if knee_budget is not None and knee_coverage is not None:
            print(
                f"Kneedle diminishing-returns point for {model_label}: "
                f"€{knee_budget:.2f}M budget, "
                f"{knee_coverage:.2f}% coverage"
            )
        else:
            print(
                f"No Kneedle diminishing-returns point detected "
                f"for {model_label}."
            )

        plot_model(
            summary=summary,
            model=model,
            output_dir=OUTPUT_DIR,
            reference_points=reference_points,
            year=year,
        )


if __name__ == "__main__":
    main(year=2025)
    main(year=2024)
    main()
