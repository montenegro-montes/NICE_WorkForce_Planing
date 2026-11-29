#!/usr/bin/env python3
"""Independent Work Role breadth-effect analysis for Ransomware.

This script does not alter the optimization implementation. It reads the
ATTACK-BERT A/B/C mappings, calls the existing greedy optimizer, performs the
specified statistical tests, and writes analysis-only CSV/LaTeX outputs.
"""

from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd
from scipy import stats


SCRIPT_DIR = Path(__file__).resolve().parent
SCENARIO_DIR = SCRIPT_DIR.parent
PROJECT_DIR = SCENARIO_DIR.parent
COST_CODE_DIR = SCENARIO_DIR / "3-Cost"
if str(COST_CODE_DIR) not in sys.path:
    sys.path.insert(0, str(COST_CODE_DIR))

from threat_budget_coverage import (  # noqa: E402
    budget_curve,
    kneedle_saturation_point,
    load_inputs,
    optimize_greedy,
    prepare_problem,
)


YEARS = (2024, 2025)
VARIANTS = ("A", "B", "C")
MODEL = "ATTACK-BERT"
MODEL_FILE_TOKEN = "attack_bert"
SCENARIO_ID = "RANSOMWARE"
ALPHA = 0.70
COST_SCENARIO = "avg"
CURRENT_ROLES = ("DD-WRL-004", "DD-WRL-006")
EXPECTED_INITIAL_COST = 320_000.0
MAX_TOTAL_BUDGET = 5_000_000.0
TOTAL_BUDGET_GRID = (
    400_000,
    500_000,
    600_000,
    700_000,
    800_000,
    900_000,
    1_000_000,
    1_250_000,
    1_500_000,
    1_750_000,
    2_000_000,
    2_250_000,
    2_500_000,
    2_750_000,
    3_000_000,
    3_250_000,
    3_500_000,
    3_750_000,
    4_000_000,
    4_250_000,
    4_500_000,
    4_750_000,
    5_000_000,
)


def _config_fields(
    year: int,
    variant: str,
    number_of_roles: int,
    number_of_tasks: int,
    number_of_techniques: int,
) -> dict:
    return {
        "year": year,
        "variant": variant,
        "model": MODEL,
        "alpha": ALPHA,
        "current_workforce": ";".join(CURRENT_ROLES),
        "number_of_roles": number_of_roles,
        "number_of_tasks": number_of_tasks,
        "number_of_techniques": number_of_techniques,
    }


def _safe_spearman(x: pd.Series, y: pd.Series) -> tuple[float, float, int]:
    frame = pd.concat([x, y], axis=1).dropna()
    n = len(frame)
    if n < 3 or frame.iloc[:, 0].nunique() < 2 or frame.iloc[:, 1].nunique() < 2:
        return math.nan, math.nan, n
    result = stats.spearmanr(frame.iloc[:, 0], frame.iloc[:, 1])
    return float(result.statistic), float(result.pvalue), n


def _partial_spearman(
    x: pd.Series,
    y: pd.Series,
    controls: pd.DataFrame,
) -> tuple[float, float, int]:
    frame = pd.concat([x.rename("x"), y.rename("y"), controls], axis=1).dropna()
    n = len(frame)
    k = controls.shape[1]
    if n <= k + 2:
        return math.nan, math.nan, n

    ranked = frame.rank(method="average")
    x_rank = ranked["x"].to_numpy(dtype=float)
    y_rank = ranked["y"].to_numpy(dtype=float)
    z = ranked.drop(columns=["x", "y"]).to_numpy(dtype=float)
    design = np.column_stack([np.ones(n), z])
    x_resid = x_rank - design @ np.linalg.lstsq(design, x_rank, rcond=None)[0]
    y_resid = y_rank - design @ np.linalg.lstsq(design, y_rank, rcond=None)[0]
    if np.ptp(x_resid) == 0 or np.ptp(y_resid) == 0:
        return math.nan, math.nan, n

    rho = float(np.corrcoef(x_resid, y_resid)[0, 1])
    degrees_freedom = n - k - 2
    if degrees_freedom <= 0 or abs(rho) >= 1:
        pvalue = 0.0 if abs(rho) >= 1 else math.nan
    else:
        t_value = rho * math.sqrt(degrees_freedom / max(1e-15, 1 - rho**2))
        pvalue = float(2 * stats.t.sf(abs(t_value), degrees_freedom))
    return rho, pvalue, n


def _cliffs_delta(first: Iterable[float], second: Iterable[float]) -> float:
    x = np.asarray(list(first), dtype=float)
    y = np.asarray(list(second), dtype=float)
    x = x[np.isfinite(x)]
    y = y[np.isfinite(y)]
    if len(x) == 0 or len(y) == 0:
        return math.nan
    differences = x[:, None] - y[None, :]
    return float((np.sum(differences > 0) - np.sum(differences < 0)) / differences.size)


def _group_comparison(first: pd.Series, second: pd.Series) -> dict:
    x = pd.to_numeric(first, errors="coerce").dropna().to_numpy(dtype=float)
    y = pd.to_numeric(second, errors="coerce").dropna().to_numpy(dtype=float)
    result = {
        "group_1_n": len(x),
        "group_1_median": float(np.median(x)) if len(x) else math.nan,
        "group_1_q1": float(np.quantile(x, 0.25)) if len(x) else math.nan,
        "group_1_q3": float(np.quantile(x, 0.75)) if len(x) else math.nan,
        "group_1_iqr": float(np.quantile(x, 0.75) - np.quantile(x, 0.25)) if len(x) else math.nan,
        "group_2_n": len(y),
        "group_2_median": float(np.median(y)) if len(y) else math.nan,
        "group_2_q1": float(np.quantile(y, 0.25)) if len(y) else math.nan,
        "group_2_q3": float(np.quantile(y, 0.75)) if len(y) else math.nan,
        "group_2_iqr": float(np.quantile(y, 0.75) - np.quantile(y, 0.25)) if len(y) else math.nan,
        "mann_whitney_u": math.nan,
        "p_raw": math.nan,
        "cliffs_delta": _cliffs_delta(x, y),
    }
    if len(x) and len(y):
        test = stats.mannwhitneyu(x, y, alternative="two-sided", method="auto")
        result["mann_whitney_u"] = float(test.statistic)
        result["p_raw"] = float(test.pvalue)
    return result


def _holm_adjust(frame: pd.DataFrame, p_column: str, family_columns: list[str]) -> pd.Series:
    adjusted = pd.Series(math.nan, index=frame.index, dtype=float)
    for _, indexes in frame.groupby(family_columns, dropna=False).groups.items():
        valid = frame.loc[indexes, p_column].dropna().sort_values()
        m = len(valid)
        running = 0.0
        for rank, (index, pvalue) in enumerate(valid.items(), start=1):
            candidate = min(1.0, (m - rank + 1) * float(pvalue))
            running = max(running, candidate)
            adjusted.loc[index] = running
    return adjusted


def _load_configuration(data_root: Path, role_costs: Path, year: int, variant: str):
    tasks_file = data_root / str(year) / "tasks" / f"scenario_tasks_{year}_{variant}_{MODEL_FILE_TOKEN}.csv"
    roles_summary_file = data_root / str(year) / "roles" / f"enisa_roles_{year}_{variant}_{MODEL_FILE_TOKEN}.csv"
    roles_details_file = data_root / str(year) / "roles" / f"enisa_roles_{year}_{variant}_{MODEL_FILE_TOKEN}_details.csv"
    for path in (tasks_file, roles_summary_file, roles_details_file, role_costs):
        if not path.exists():
            raise FileNotFoundError(path)

    scenario_tasks, role_details, costs = load_inputs(tasks_file, roles_details_file, role_costs)
    problem = prepare_problem(
        scenario_tasks,
        role_details,
        costs,
        SCENARIO_ID,
        COST_SCENARIO,
    )
    role_summary = pd.read_csv(roles_summary_file, low_memory=False)
    role_summary = role_summary.loc[
        role_summary["scenario_id"].astype(str).str.upper() == SCENARIO_ID
    ].copy()
    role_summary = role_summary.rename(columns={"work_role": "role_id"})
    role_summary["role_id"] = role_summary["role_id"].astype(str).str.strip()

    relevant_details = role_details.loc[
        role_details["scenario_id"].astype(str).str.upper() == SCENARIO_ID
    ].copy()
    embedding_models = sorted(
        relevant_details["embedding_model"].dropna().astype(str).unique().tolist()
    )
    recomputed = (
        relevant_details.groupby("role_id", as_index=False)
        .agg(
            recomputed_covered_tasks=("task_id", "nunique"),
            recomputed_covered_techniques=("attack_id", "nunique"),
        )
    )
    role_summary = role_summary.merge(recomputed, on="role_id", how="left")
    role_summary.attrs["embedding_models"] = embedding_models
    role_summary["tasks_count_consistent"] = (
        role_summary["covered_tasks"] == role_summary["recomputed_covered_tasks"]
    )
    role_summary["techniques_count_consistent"] = (
        role_summary["covered_techniques"] == role_summary["recomputed_covered_techniques"]
    )
    return problem, role_summary, tasks_file, roles_summary_file, roles_details_file


def _ranking_analysis(base: dict, roles: pd.DataFrame) -> dict:
    ranked = roles.sort_values(["role_score", "role_id"], ascending=[False, True]).copy()
    ranked["relevance_position"] = np.arange(1, len(ranked) + 1)
    ranked["top_10"] = ranked["relevance_position"] <= 10

    rho_score, p_score, n_score = _safe_spearman(ranked["covered_tasks"], ranked["role_score"])
    partial_score, partial_p, partial_n = _partial_spearman(
        ranked["covered_tasks"],
        ranked["role_score"],
        ranked[["covered_techniques"]],
    )
    rho_position, p_position, n_position = _safe_spearman(
        ranked["covered_tasks"], ranked["relevance_position"]
    )
    comparison = _group_comparison(
        ranked.loc[ranked["top_10"], "covered_tasks"],
        ranked.loc[~ranked["top_10"], "covered_tasks"],
    )
    return {
        **base,
        "rho_tasks_role_score": rho_score,
        "p_tasks_role_score_raw": p_score,
        "n_tasks_role_score": n_score,
        "partial_rho_tasks_role_score_given_techniques": partial_score,
        "partial_p_tasks_role_score_given_techniques_raw": partial_p,
        "partial_n_tasks_role_score_given_techniques": partial_n,
        "rho_tasks_relevance_position": rho_position,
        "p_tasks_relevance_position_raw": p_position,
        "n_tasks_relevance_position": n_position,
        "top10_n": comparison["group_1_n"],
        "top10_tasks_median": comparison["group_1_median"],
        "top10_tasks_q1": comparison["group_1_q1"],
        "top10_tasks_q3": comparison["group_1_q3"],
        "top10_tasks_iqr": comparison["group_1_iqr"],
        "remaining_n": comparison["group_2_n"],
        "remaining_tasks_median": comparison["group_2_median"],
        "remaining_tasks_q1": comparison["group_2_q1"],
        "remaining_tasks_q3": comparison["group_2_q3"],
        "remaining_tasks_iqr": comparison["group_2_iqr"],
        "top10_vs_remaining_u": comparison["mann_whitney_u"],
        "top10_vs_remaining_p_raw": comparison["p_raw"],
        "top10_vs_remaining_cliffs_delta": comparison["cliffs_delta"],
    }


def _optimization_analysis(base: dict, problem: dict):
    initial_cost = sum(problem["role_cost"].get(role, 0.0) for role in CURRENT_ROLES)
    total_budgets = sorted({initial_cost, *TOTAL_BUDGET_GRID})
    additional_budgets = [max(0.0, value - initial_cost) for value in total_budgets]
    curve = budget_curve(
        problem,
        additional_budgets,
        algorithm="greedy",
        coverage_mode="hybrid",
        current_roles=CURRENT_ROLES,
        task_alpha=ALPHA,
    )
    curve["budget"] = curve["total_budget"]
    curve["budget_million"] = curve["budget"] / 1_000_000
    knee = kneedle_saturation_point(curve, "hybrid_coverage_pct", sensitivity=1.0)

    max_result = optimize_greedy(
        problem,
        max(0.0, MAX_TOTAL_BUDGET - initial_cost),
        "hybrid",
        CURRENT_ROLES,
        ALPHA,
    )
    candidate_ids = sorted(set(problem["role_tasks"]) - set(CURRENT_ROLES))
    role_metrics = pd.DataFrame({
        "role_id": candidate_ids,
        "n_tasks": [len(problem["role_tasks"].get(role, set())) for role in candidate_ids],
        "n_techniques": [len(problem["role_techniques"].get(role, set())) for role in candidate_ids],
        "annual_cost": [problem["role_cost"].get(role, math.nan) for role in candidate_ids],
    })

    selected_metrics = pd.DataFrame(max_result.selected_roles)
    if selected_metrics.empty:
        selected_metrics = pd.DataFrame(columns=[
            "role_id", "selection_order", "marginal_coverage_gain_pct", "gain_per_100k"
        ])
    selected_metrics = selected_metrics.rename(columns={
        "marginal_coverage_gain_pct": "marginal_hybrid_gain_pct",
        "gain_per_100k": "marginal_rowi_pp_per_100k",
    })
    role_metrics = role_metrics.merge(
        selected_metrics[[
            "role_id", "selection_order", "marginal_hybrid_gain_pct", "marginal_rowi_pp_per_100k"
        ]],
        on="role_id",
        how="left",
    )

    entry_budget: dict[str, float] = {}
    for _, row in curve.sort_values("budget").iterrows():
        role_ids = [value for value in str(row.get("selected_role_ids_ordered", "")).split(";") if value]
        for role_id in role_ids:
            entry_budget.setdefault(role_id, float(row["budget"]))
    role_metrics["minimum_entry_budget"] = role_metrics["role_id"].map(entry_budget)

    optimization_rows = []
    outcomes = {
        "greedy_selection_order": "selection_order",
        "marginal_hybrid_coverage_gain": "marginal_hybrid_gain_pct",
        "marginal_rowi": "marginal_rowi_pp_per_100k",
        "minimum_entry_budget": "minimum_entry_budget",
    }
    outcome_denominators = {
        "greedy_selection_order": "not_applicable",
        "marginal_hybrid_coverage_gain": "not_applicable",
        "marginal_rowi": "annual_cost_of_the_added_role",
        "minimum_entry_budget": "total_available_annual_budget",
    }
    for outcome, column in outcomes.items():
        rho, pvalue, n = _safe_spearman(role_metrics["n_tasks"], role_metrics[column])
        partial_rho, partial_p, partial_n = _partial_spearman(
            role_metrics["n_tasks"],
            role_metrics[column],
            role_metrics[["n_techniques", "annual_cost"]],
        )
        optimization_rows.append({
            **base,
            "outcome": outcome,
            "outcome_denominator": outcome_denominators[outcome],
            "rho": rho,
            "p_raw": pvalue,
            "n_complete": n,
            "partial_rho_given_techniques_and_cost": partial_rho,
            "partial_p_raw": partial_p,
            "partial_n_complete": partial_n,
            "number_of_candidate_roles": len(role_metrics),
            "number_of_roles_selected_at_max_budget": len(max_result.selected_roles),
            "max_total_budget": MAX_TOTAL_BUDGET,
        })

    if knee is None:
        knee_budget = math.nan
        knee_coverage = math.nan
        knee_total_workforce_cost = math.nan
        knee_gain_per_100k_available_budget = math.nan
        knee_rowi_per_100k_actual_spend = math.nan
        selected_at_knee: set[str] = set()
        knee_status = "not_detected"
    else:
        knee_budget = float(knee["budget"])
        knee_coverage = float(knee["coverage"])
        nearest_index = int((curve["budget"] - knee_budget).abs().idxmin())
        knee_row = curve.loc[nearest_index]
        knee_total_workforce_cost = float(knee_row["total_spent"])
        knee_gain_per_100k_available_budget = float(
            knee_row["marginal_hybrid_gain_per_100k_available_budget"]
        )
        knee_rowi_per_100k_actual_spend = float(
            knee_row["marginal_hybrid_rowi_per_100k_actual_spend"]
        )
        selected_at_knee = {
            value for value in str(knee_row.get("selected_role_ids_ordered", "")).split(";") if value
        }
        knee_status = "detected"

    role_metrics["selected_at_kneedle"] = role_metrics["role_id"].isin(selected_at_knee)
    knee_rows = []
    for variable, column in {
        "n_tasks": "n_tasks",
        "n_techniques": "n_techniques",
        "annual_cost": "annual_cost",
    }.items():
        comparison = _group_comparison(
            role_metrics.loc[role_metrics["selected_at_kneedle"], column],
            role_metrics.loc[~role_metrics["selected_at_kneedle"], column],
        )
        knee_rows.append({
            **base,
            "comparison_variable": variable,
            "selected_group": "additional_roles_selected_at_kneedle",
            "comparison_group": "candidate_roles_not_selected_at_kneedle",
            "selected_n": comparison["group_1_n"],
            "selected_median": comparison["group_1_median"],
            "selected_q1": comparison["group_1_q1"],
            "selected_q3": comparison["group_1_q3"],
            "selected_iqr": comparison["group_1_iqr"],
            "not_selected_n": comparison["group_2_n"],
            "not_selected_median": comparison["group_2_median"],
            "not_selected_q1": comparison["group_2_q1"],
            "not_selected_q3": comparison["group_2_q3"],
            "not_selected_iqr": comparison["group_2_iqr"],
            "mann_whitney_u": comparison["mann_whitney_u"],
            "p_raw": comparison["p_raw"],
            "cliffs_delta": comparison["cliffs_delta"],
            "kneedle_status": knee_status,
            "kneedle_budget": knee_budget,
            "kneedle_hybrid_coverage_pct": knee_coverage,
            "kneedle_marginal_hybrid_gain_per_100k_available_budget": (
                knee_gain_per_100k_available_budget
            ),
            "kneedle_marginal_hybrid_rowi_per_100k_actual_spend": (
                knee_rowi_per_100k_actual_spend
            ),
            "initial_workforce": ";".join(CURRENT_ROLES),
            "initial_workforce_cost": initial_cost,
            "initial_task_coverage_pct": max_result.initial_task_coverage_pct,
            "initial_weighted_task_coverage_pct": max_result.initial_weighted_task_coverage_pct,
            "initial_technique_coverage_pct": max_result.initial_technique_coverage_pct,
            "initial_hybrid_coverage_pct": max_result.initial_hybrid_coverage_pct,
            "additional_selected_roles": ";".join(sorted(selected_at_knee)),
            "additional_selected_role_count": len(selected_at_knee),
            "total_workforce_cost": (
                knee_total_workforce_cost
            ),
        })

    audit = {
        **base,
        "objective": "Hybrid Coverage",
        "cost_scenario": "average",
        "initial_workforce": ";".join(CURRENT_ROLES),
        "initial_workforce_cost": initial_cost,
        "initial_cost_matches_320000": bool(math.isclose(initial_cost, EXPECTED_INITIAL_COST)),
        "initial_task_coverage_pct": max_result.initial_task_coverage_pct,
        "initial_weighted_task_coverage_pct": max_result.initial_weighted_task_coverage_pct,
        "initial_technique_coverage_pct": max_result.initial_technique_coverage_pct,
        "initial_hybrid_coverage_pct": max_result.initial_hybrid_coverage_pct,
        "kneedle_status": knee_status,
        "kneedle_budget": knee_budget,
        "kneedle_hybrid_coverage_pct": knee_coverage,
        "kneedle_marginal_hybrid_gain_per_100k_available_budget": (
            knee_gain_per_100k_available_budget
        ),
        "kneedle_marginal_hybrid_rowi_per_100k_actual_spend": (
            knee_rowi_per_100k_actual_spend
        ),
        "additional_selected_roles_at_kneedle": ";".join(sorted(selected_at_knee)),
        "additional_selected_role_count_at_kneedle": len(selected_at_knee),
        "total_workforce_cost_at_kneedle": knee_total_workforce_cost,
        "current_roles_excluded_from_additional_selection": not bool(
            set(CURRENT_ROLES)
            & (
                set(selected_at_knee)
                | {str(role["role_id"]) for role in max_result.selected_roles}
            )
        ),
        "empty_initial_workforce_used": False,
    }
    return optimization_rows, knee_rows, audit


def _apply_corrections(
    ranking: pd.DataFrame,
    optimization: pd.DataFrame,
    knee: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    ranking_families = {
        "p_tasks_role_score_raw": "ranking_tasks_role_score",
        "partial_p_tasks_role_score_given_techniques_raw": "ranking_partial_tasks_role_score",
        "p_tasks_relevance_position_raw": "ranking_tasks_position",
        "top10_vs_remaining_p_raw": "ranking_top10_mann_whitney",
    }
    for p_column, family in ranking_families.items():
        ranking[f"{p_column.removesuffix('_raw')}_holm"] = _holm_adjust(
            ranking.assign(holm_family=family), p_column, ["holm_family"]
        )

    optimization["p_holm"] = _holm_adjust(
        optimization, "p_raw", ["outcome"]
    )
    optimization["partial_p_holm"] = _holm_adjust(
        optimization, "partial_p_raw", ["outcome"]
    )
    optimization["holm_family_direct"] = (
        "optimization_direct_" + optimization["outcome"]
    )
    optimization["holm_family_partial"] = (
        "optimization_partial_" + optimization["outcome"]
    )

    knee["p_holm"] = _holm_adjust(
        knee, "p_raw", ["comparison_variable"]
    )
    knee["holm_family"] = "kneedle_mann_whitney_" + knee["comparison_variable"]
    return ranking, optimization, knee


def _range_text(series: pd.Series, digits: int = 3) -> str:
    values = pd.to_numeric(series, errors="coerce").dropna()
    if values.empty:
        return "NA"
    return f"[{values.min():.{digits}f}, {values.max():.{digits}f}]"


def _p_range_text(series: pd.Series) -> str:
    values = pd.to_numeric(series, errors="coerce").dropna()
    if values.empty:
        return "NA"
    return f"[{values.min():.2e}, {values.max():.2e}]"


def _write_latex(path: Path, ranking: pd.DataFrame, optimization: pd.DataFrame, knee: pd.DataFrame) -> None:
    rows = [
        ("Ranking: $n_{tasks}$ vs. role score", _range_text(ranking["rho_tasks_role_score"]), _p_range_text(ranking["p_tasks_role_score_holm"]), _range_text(ranking["partial_rho_tasks_role_score_given_techniques"]), _p_range_text(ranking["partial_p_tasks_role_score_given_techniques_holm"])),
        ("Greedy selection order", _range_text(optimization.loc[optimization["outcome"] == "greedy_selection_order", "rho"]), _p_range_text(optimization.loc[optimization["outcome"] == "greedy_selection_order", "p_holm"]), _range_text(optimization.loc[optimization["outcome"] == "greedy_selection_order", "partial_rho_given_techniques_and_cost"]), _p_range_text(optimization.loc[optimization["outcome"] == "greedy_selection_order", "partial_p_holm"])),
        ("Marginal Hybrid Coverage gain", _range_text(optimization.loc[optimization["outcome"] == "marginal_hybrid_coverage_gain", "rho"]), _p_range_text(optimization.loc[optimization["outcome"] == "marginal_hybrid_coverage_gain", "p_holm"]), _range_text(optimization.loc[optimization["outcome"] == "marginal_hybrid_coverage_gain", "partial_rho_given_techniques_and_cost"]), _p_range_text(optimization.loc[optimization["outcome"] == "marginal_hybrid_coverage_gain", "partial_p_holm"])),
        ("Marginal ROWI", _range_text(optimization.loc[optimization["outcome"] == "marginal_rowi", "rho"]), _p_range_text(optimization.loc[optimization["outcome"] == "marginal_rowi", "p_holm"]), _range_text(optimization.loc[optimization["outcome"] == "marginal_rowi", "partial_rho_given_techniques_and_cost"]), _p_range_text(optimization.loc[optimization["outcome"] == "marginal_rowi", "partial_p_holm"])),
        ("Minimum entry budget", _range_text(optimization.loc[optimization["outcome"] == "minimum_entry_budget", "rho"]), _p_range_text(optimization.loc[optimization["outcome"] == "minimum_entry_budget", "p_holm"]), _range_text(optimization.loc[optimization["outcome"] == "minimum_entry_budget", "partial_rho_given_techniques_and_cost"]), _p_range_text(optimization.loc[optimization["outcome"] == "minimum_entry_budget", "partial_p_holm"])),
        ("Kneedle selected vs. non-selected: $n_{tasks}$", _range_text(knee.loc[knee["comparison_variable"] == "n_tasks", "cliffs_delta"]), _p_range_text(knee.loc[knee["comparison_variable"] == "n_tasks", "p_holm"]), "--", "--"),
    ]
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Observed ranges for the Work Role breadth-effect analysis across the six ATTACK-BERT configurations (Ransomware 2024--2025; variants A--C).}",
        r"\label{tab:work-role-breadth}",
        r"\begin{tabular}{lcccc}",
        r"\toprule",
        "Analysis & Direct $\\rho$ / $\\delta$ & Direct $p_{\\mathrm{Holm}}$ & Partial $\\rho$ & Partial $p_{\\mathrm{Holm}}$ \\\\",
        r"\midrule",
    ]
    for label, direct, direct_p, partial, partial_p in rows:
        lines.append(
            f"{label} & {direct} & {direct_p} & {partial} & {partial_p} \\\\"
        )
    lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\begin{flushleft}\footnotesize",
        r"Ranges retain only observed values; each Holm-adjusted $p$ range corresponds to the effect estimate immediately preceding it. Partial rank correlations control for $n_{techniques}$ in the relevance ranking and for both $n_{techniques}$ and annual cost in the optimization analysis. Missing statistics are reported as NA in the CSV files. The term Work Role breadth effect is used descriptively and does not imply bias.",
        r"\end{flushleft}",
        r"\end{table}",
    ])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run(data_root: Path, role_costs: Path, output_dir: Path) -> None:
    ranking_rows = []
    optimization_rows = []
    knee_rows = []
    summary_rows = []

    for year in YEARS:
        for variant in VARIANTS:
            problem, roles, tasks_file, summary_file, details_file = _load_configuration(
                data_root, role_costs, year, variant
            )
            base = _config_fields(
                year,
                variant,
                len(roles),
                len(problem["all_tasks"]),
                len(problem["all_techniques"]),
            )
            ranking_rows.append(_ranking_analysis(base, roles))
            config_optimization, config_knee, audit = _optimization_analysis(base, problem)
            optimization_rows.extend(config_optimization)
            knee_rows.extend(config_knee)

            task_mismatches = int((~roles["tasks_count_consistent"].fillna(False)).sum())
            technique_mismatches = int((~roles["techniques_count_consistent"].fillna(False)).sum())
            audit.update({
                "ranking_source_file": str(summary_file),
                "task_source_file": str(tasks_file),
                "role_detail_source_file": str(details_file),
                "covered_tasks_definition": "total distinct scenario-relevant Tasks associated with the Work Role",
                "covered_techniques_definition": "total distinct scenario-relevant ATT&CK techniques associated with the Work Role",
                "task_count_mismatches_summary_vs_details": task_mismatches,
                "technique_count_mismatches_summary_vs_details": technique_mismatches,
                "source_counts_consistent": task_mismatches == 0 and technique_mismatches == 0,
                "source_embedding_models": ";".join(roles.attrs.get("embedding_models", [])),
                "source_model_consistent": roles.attrs.get("embedding_models", []) == ["basel/ATTACK-BERT"],
                "configuration_consistent": (
                    task_mismatches == 0
                    and technique_mismatches == 0
                    and audit["initial_cost_matches_320000"]
                    and audit["current_roles_excluded_from_additional_selection"]
                    and roles.attrs.get("embedding_models", []) == ["basel/ATTACK-BERT"]
                    and not audit["empty_initial_workforce_used"]
                ),
                "inconsistency_note": (
                    ""
                    if task_mismatches == 0 and technique_mismatches == 0 and audit["initial_cost_matches_320000"]
                    else (
                        f"task_count_mismatches={task_mismatches}; "
                        f"technique_count_mismatches={technique_mismatches}; "
                        f"initial_workforce_cost={audit['initial_workforce_cost']}"
                    )
                ),
            })
            summary_rows.append(audit)

    ranking = pd.DataFrame(ranking_rows)
    optimization = pd.DataFrame(optimization_rows)
    knee = pd.DataFrame(knee_rows)
    summary = pd.DataFrame(summary_rows)
    ranking, optimization, knee = _apply_corrections(ranking, optimization, knee)

    output_dir.mkdir(parents=True, exist_ok=True)
    ranking.to_csv(output_dir / "work_role_breadth_ranking.csv", index=False)
    optimization.to_csv(output_dir / "work_role_breadth_optimization.csv", index=False)
    knee.to_csv(output_dir / "work_role_breadth_kneedle.csv", index=False)
    summary.to_csv(output_dir / "work_role_breadth_summary.csv", index=False)
    _write_latex(output_dir / "work_role_breadth_table.tex", ranking, optimization, knee)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data-root",
        type=Path,
        default=SCENARIO_DIR / "output" / "all_models",
    )
    parser.add_argument(
        "--role-costs",
        type=Path,
        default=SCENARIO_DIR / "data" / "role_costs.csv",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=SCENARIO_DIR / "output" / "work_role_breadth",
    )
    args = parser.parse_args()
    run(args.data_root, args.role_costs, args.output_dir)


if __name__ == "__main__":
    main()
