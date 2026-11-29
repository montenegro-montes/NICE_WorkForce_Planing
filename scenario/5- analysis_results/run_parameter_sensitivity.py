#!/usr/bin/env python3
"""One-at-a-time alpha/lambda sensitivity analysis for ransomware.

The script reuses the existing ATTACK-BERT mappings and production optimizer.
It validates the alpha=0.70, lambda=0.60 baseline against Table 9 before
writing any output.
"""

from __future__ import annotations

import math
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import spearmanr


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = Path(os.environ.get("REPRODUCE_OUTPUT_DIR", ROOT / "scenario/output")) / "analysis_results/parameter_sensitivity"
sys.path.insert(0, str(ROOT / "web-force"))

from threat_budget_coverage import (  # noqa: E402
    budget_curve,
    kneedle_saturation_point,
    load_inputs,
    prepare_problem,
)


YEARS = (2024, 2025)
VARIANTS = ("A", "B", "C")
ALPHAS = (0.50, 0.70, 0.90)
LAMBDAS = (0.40, 0.60, 0.80)
BASE_ALPHA = 0.70
BASE_LAMBDA = 0.60
CURRENT_ROLES = ("DD-WRL-004", "DD-WRL-006")
BUDGETS = (
    400_000, 500_000, 600_000, 700_000, 800_000, 900_000,
    1_000_000, 1_250_000, 1_500_000, 1_750_000, 2_000_000,
    2_250_000, 2_500_000, 2_750_000, 3_000_000, 3_250_000,
    3_500_000, 3_750_000, 4_000_000, 4_250_000, 4_500_000,
    4_750_000, 5_000_000,
)

# Budget ($M), workforce cost ($), additional roles, Hybrid Coverage (%).
TABLE_9 = {
    (2024, "A"): (1.25, 1_225_160, 7, 73.3),
    (2024, "B"): (1.25, 1_225_160, 7, 72.4),
    (2024, "C"): (1.25, 1_225_160, 7, 72.9),
    (2025, "A"): (1.75, 1_745_560, 11, 81.7),
    (2025, "B"): (1.75, 1_745_560, 11, 81.3),
    (2025, "C"): (1.50, 1_463_960, 9, 77.4),
}


def input_files(year: int, variant: str) -> tuple[Path, Path, Path]:
    base = ROOT / f"scenario/output/all_models/{year}"
    return (
        base / "tasks" / f"scenario_tasks_{year}_{variant}_attack_bert.csv",
        base / "roles" / f"enisa_roles_{year}_{variant}_attack_bert_details.csv",
        base / "roles" / f"enisa_roles_{year}_{variant}_attack_bert.csv",
    )


def curve_at_alpha(problem: dict, alpha: float) -> tuple[pd.Series, list[str]]:
    initial_cost = sum(problem["role_cost"][role] for role in CURRENT_ROLES)
    total_budgets = sorted({initial_cost, *BUDGETS})
    curve = budget_curve(
        problem,
        [max(0.0, budget - initial_cost) for budget in total_budgets],
        algorithm="greedy",
        coverage_mode="hybrid",
        current_roles=CURRENT_ROLES,
        task_alpha=alpha,
    )
    curve["budget"] = curve["total_budget"]
    knee = kneedle_saturation_point(
        curve, "hybrid_coverage_pct", sensitivity=1.0
    )
    if knee is None:
        raise RuntimeError("Kneedle did not detect a point")
    row = curve.loc[
        (curve["budget"] - float(knee["budget"])).abs().idxmin()
    ]
    roles = [
        role
        for role in str(row["selected_role_ids_ordered"]).split(";")
        if role
    ]
    return row, roles


def rank_at_lambda(role_file: Path, lambda_value: float) -> pd.DataFrame:
    roles = pd.read_csv(role_file, low_memory=False)
    roles = roles.loc[
        roles["scenario_id"].astype(str).str.upper() == "RANSOMWARE"
    ].copy()
    roles["recomputed_role_score"] = (
        lambda_value * roles["technique_coverage"]
        + (1.0 - lambda_value) * roles["semantic_evidence"]
    )
    return roles.sort_values(
        ["recomputed_role_score", "work_role"],
        ascending=[False, True],
        kind="stable",
    ).reset_index(drop=True)


def validate_baseline(
    alpha_cache: dict[tuple[int, str, float], tuple[pd.Series, list[str]]],
) -> None:
    discrepancies: list[dict] = []
    for year in YEARS:
        for variant in VARIANTS:
            row, roles = alpha_cache[(year, variant, BASE_ALPHA)]
            budget_m, cost, additional_roles, hybrid = TABLE_9[(year, variant)]
            checks = {
                "budget_million": (
                    float(row["budget"]) / 1_000_000,
                    budget_m,
                    math.isclose(
                        float(row["budget"]) / 1_000_000,
                        budget_m,
                        abs_tol=1e-12,
                    ),
                ),
                "workforce_cost": (
                    float(row["total_spent"]),
                    cost,
                    math.isclose(float(row["total_spent"]), cost, abs_tol=0.5),
                ),
                "additional_roles": (
                    len(roles), additional_roles, len(roles) == additional_roles
                ),
                "hybrid_coverage_1dp": (
                    round(float(row["hybrid_coverage_pct"]), 1),
                    hybrid,
                    round(float(row["hybrid_coverage_pct"]), 1) == hybrid,
                ),
            }
            for field, (obtained, expected, matches) in checks.items():
                if not matches:
                    discrepancies.append({
                        "year": year,
                        "variant": variant,
                        "field": field,
                        "obtained": obtained,
                        "table_9": expected,
                    })

            _, _, role_file = input_files(year, variant)
            reconstructed = rank_at_lambda(role_file, BASE_LAMBDA)
            if not np.allclose(
                reconstructed["recomputed_role_score"],
                reconstructed["role_score"],
                rtol=0,
                atol=1e-12,
            ):
                discrepancies.append({
                    "year": year,
                    "variant": variant,
                    "field": "lambda_role_score",
                    "obtained": "recomputed values differ",
                    "table_9": "stored lambda=0.60 role_score",
                })

    if discrepancies:
        print(pd.DataFrame(discrepancies).to_string(index=False))
        raise SystemExit("Baseline mismatch; sensitivity analysis stopped.")


def build_results() -> pd.DataFrame:
    costs_file = ROOT / "data/role_costs.csv"
    alpha_cache: dict = {}
    baseline_roles: dict = {}

    for year in YEARS:
        for variant in VARIANTS:
            task_file, detail_file, role_file = input_files(year, variant)
            for path in (task_file, detail_file, role_file, costs_file):
                if not path.exists():
                    raise FileNotFoundError(path)
            tasks, details, costs = load_inputs(
                task_file, detail_file, costs_file
            )
            problem = prepare_problem(
                tasks, details, costs, "RANSOMWARE", "avg"
            )
            for alpha in ALPHAS:
                alpha_cache[(year, variant, alpha)] = curve_at_alpha(
                    problem, alpha
                )
            baseline_roles[(year, variant)] = alpha_cache[
                (year, variant, BASE_ALPHA)
            ][1]

    validate_baseline(alpha_cache)
    rows: list[dict] = []

    for year in YEARS:
        for variant in VARIANTS:
            baseline_set = set(baseline_roles[(year, variant)])
            for alpha in ALPHAS:
                row, roles = alpha_cache[(year, variant, alpha)]
                selected_set = set(roles)
                union = baseline_set | selected_set
                common_hybrid = (
                    BASE_ALPHA * float(row["weighted_task_coverage_pct"])
                    + (1.0 - BASE_ALPHA)
                    * float(row["technique_coverage_pct"])
                )
                rows.append({
                    "analysis": "alpha",
                    "year": year,
                    "variant": variant,
                    "parameter": "alpha",
                    "parameter_value": alpha,
                    "fixed_alpha": np.nan,
                    "fixed_lambda": BASE_LAMBDA,
                    "kneedle_budget": float(row["budget"]),
                    "actual_workforce_cost": float(row["total_spent"]),
                    "additional_role_count": len(roles),
                    "selected_roles": ";".join(roles),
                    "task_coverage_pct": float(row["task_coverage_pct"]),
                    "weighted_task_coverage_pct": float(
                        row["weighted_task_coverage_pct"]
                    ),
                    "technique_coverage_pct": float(
                        row["technique_coverage_pct"]
                    ),
                    "hybrid_coverage_pct_native": float(
                        row["hybrid_coverage_pct"]
                    ),
                    "hybrid_coverage_pct_common_alpha_070": common_hybrid,
                    "selected_roles_jaccard_vs_alpha_070": (
                        len(baseline_set & selected_set) / len(union)
                        if union else 1.0
                    ),
                    "spearman_rho_vs_lambda_060": np.nan,
                    "top10_overlap_vs_lambda_060": np.nan,
                    "top5_position_changes": np.nan,
                    "base_top5": "",
                    "tested_top5": "",
                    "top5_changes_detail": "",
                })

            _, _, role_file = input_files(year, variant)
            base = rank_at_lambda(role_file, BASE_LAMBDA)
            base_ids = base["work_role"].tolist()
            base_positions = {role: rank for rank, role in enumerate(base_ids, 1)}
            for lambda_value in LAMBDAS:
                current = rank_at_lambda(role_file, lambda_value)
                current_ids = current["work_role"].tolist()
                current_positions = {
                    role: rank for rank, role in enumerate(current_ids, 1)
                }
                ordered_roles = sorted(base_positions)
                rho = float(spearmanr(
                    [base_positions[role] for role in ordered_roles],
                    [current_positions[role] for role in ordered_roles],
                ).statistic)
                changes = sum(
                    left != right
                    for left, right in zip(base_ids[:5], current_ids[:5])
                )
                detail = ";".join(
                    f"{index + 1}:{base_ids[index]}->{current_ids[index]}"
                    for index in range(5)
                    if base_ids[index] != current_ids[index]
                )
                rows.append({
                    "analysis": "lambda",
                    "year": year,
                    "variant": variant,
                    "parameter": "lambda",
                    "parameter_value": lambda_value,
                    "fixed_alpha": BASE_ALPHA,
                    "fixed_lambda": np.nan,
                    "kneedle_budget": np.nan,
                    "actual_workforce_cost": np.nan,
                    "additional_role_count": np.nan,
                    "selected_roles": "",
                    "task_coverage_pct": np.nan,
                    "weighted_task_coverage_pct": np.nan,
                    "technique_coverage_pct": np.nan,
                    "hybrid_coverage_pct_native": np.nan,
                    "hybrid_coverage_pct_common_alpha_070": np.nan,
                    "selected_roles_jaccard_vs_alpha_070": np.nan,
                    "spearman_rho_vs_lambda_060": rho,
                    "top10_overlap_vs_lambda_060": len(
                        set(base_ids[:10]) & set(current_ids[:10])
                    ),
                    "top5_position_changes": changes,
                    "base_top5": ";".join(base_ids[:5]),
                    "tested_top5": ";".join(current_ids[:5]),
                    "top5_changes_detail": detail,
                })

    return pd.DataFrame(rows).sort_values(
        ["analysis", "year", "variant", "parameter_value"]
    )


def write_outputs(results: pd.DataFrame) -> None:
    report = """# Parameter sensitivity analysis report

## Baseline validation

The configuration $\\tau=0.25$, $k=10$, $\\alpha=0.70$, $\\lambda=0.60$ reproduced all six rows of Table 9 for Kneedle budget, workforce cost, number of additional roles, and Hybrid Coverage rounded to one decimal. It also reproduced the stored `role_score` at $\\lambda=0.60$ to absolute tolerance $10^{-12}$.

## Inputs and implementation reused

- `threat_budget_coverage.py`: greedy optimizer, coverage functions, budget curve, and Kneedle implementation.
- `scenario/4-Analysis/work_role_breadth_analysis.py`: current workforce, budget grid, alpha baseline, average-cost scenario, and Kneedle sensitivity.
- `scenario/2-MapThreat/map_to_roles.py`: role-score definition.
- Existing ATTACK-BERT task mappings and role detail/summary CSVs.
- `data/role_costs.csv`: unchanged average Work Role costs.

No embeddings or similarities were recomputed.

## Changes

Production scripts modified: none. The analysis only writes the CSV results and Markdown report in this output directory.
"""

    OUT.mkdir(parents=True, exist_ok=True)
    results.to_csv(OUT / "parameter_sensitivity_results.csv", index=False)
    (OUT / "parameter_sensitivity_report.md").write_text(
        report, encoding="utf-8"
    )


def main() -> None:
    results = build_results()
    write_outputs(results)
    print(f"Baseline validation passed; wrote {len(results)} rows to {OUT}")


if __name__ == "__main__":
    main()
