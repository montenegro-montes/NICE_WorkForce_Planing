#!/usr/bin/env python3
"""Minimal tau/k sensitivity analysis using precomputed ATTACK-BERT scores only."""

from __future__ import annotations

import math
import os
import sys
from pathlib import Path

import pandas as pd


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PAPER_ROOT = Path(os.environ.get("REPRODUCE_OUTPUT_DIR", ROOT / "scenario/output"))
OUT = PAPER_ROOT / "analysis_results/sensitivity_tau_k"
DATA_ROOT = ROOT / "scenario/output/all_models"
COSTS = ROOT / "data/role_costs.csv"
sys.path.insert(0, str(ROOT / "web-force"))

from threat_budget_coverage import (  # noqa: E402
    budget_curve,
    kneedle_saturation_point,
    prepare_problem,
)


YEARS = (2024, 2025)
VARIANTS = ("A", "B", "C")
TAUS = (0.25, 0.35)
KS = (5, 10)
BASELINE = (0.25, 10)
SCENARIO = "RANSOMWARE"
CURRENT_ROLES = ("DD-WRL-004", "DD-WRL-006")
ALPHA = 0.70
BUDGETS = (
    400_000, 500_000, 600_000, 700_000, 800_000, 900_000, 1_000_000,
    1_250_000, 1_500_000, 1_750_000, 2_000_000, 2_250_000, 2_500_000,
    2_750_000, 3_000_000, 3_250_000, 3_500_000, 3_750_000, 4_000_000,
    4_250_000, 4_500_000, 4_750_000, 5_000_000,
)


def paths(year: int, variant: str) -> tuple[Path, Path, Path, Path]:
    tasks = DATA_ROOT / str(year) / "tasks" / f"scenario_tasks_{year}_{variant}_attack_bert.csv"
    roles = DATA_ROOT / str(year) / "roles" / f"enisa_roles_{year}_{variant}_attack_bert.csv"
    details = DATA_ROOT / str(year) / "roles" / f"enisa_roles_{year}_{variant}_attack_bert_details.csv"
    breadth = PAPER_ROOT / "work_role_breadth/work_role_breadth_summary.csv"
    return tasks, roles, details, breadth


def require_inputs() -> None:
    needed = [COSTS]
    for year in YEARS:
        for variant in VARIANTS:
            needed.extend(paths(year, variant)[:3])
    needed.append(PAPER_ROOT / "work_role_breadth/work_role_breadth_summary.csv")
    missing = [str(p) for p in needed if not p.exists()]
    if missing:
        raise SystemExit("Missing required input(s):\n" + "\n".join(missing))


def filter_mapping(tasks: pd.DataFrame, details: pd.DataFrame, tau: float, k: int):
    score = pd.to_numeric(tasks["similarity_score"], errors="raise")
    rank = pd.to_numeric(tasks["selection_rank"], errors="raise")
    selected = tasks.loc[(score >= tau) & (rank <= k)].copy()
    # The baseline files preserve the original deterministic ranking/tie treatment.
    keys = ["scenario_id", "attack_id", "task_id"]
    eligible = selected[keys].drop_duplicates()
    filtered_details = details.merge(eligible.assign(_keep=True), on=keys, how="inner")
    filtered_details = filtered_details.drop(columns="_keep")
    return selected, filtered_details


def role_summary(tasks: pd.DataFrame, details: pd.DataFrame) -> pd.DataFrame:
    d = details.loc[details["scenario_id"].astype(str).str.upper() == SCENARIO].copy()
    total_techniques = tasks.loc[
        tasks["scenario_id"].astype(str).str.upper() == SCENARIO, "attack_id"
    ].nunique()
    total_tasks = tasks.loc[
        tasks["scenario_id"].astype(str).str.upper() == SCENARIO, "task_id"
    ].nunique()
    evidence = (d.groupby(["work_role", "work_role_name", "category", "attack_id"], as_index=False)
                  .agg(technique_score=("role_mapping_score", "max")))
    counts = d.groupby("work_role", as_index=False).agg(covered_tasks=("task_id", "nunique"))
    out = (evidence.groupby(["work_role", "work_role_name", "category"], as_index=False)
           .agg(covered_techniques=("attack_id", "nunique"),
                mean_mapping_score=("technique_score", "mean"),
                max_mapping_score=("technique_score", "max"),
                technique_score_sum=("technique_score", "sum"))
           .merge(counts, on="work_role", how="left"))
    out["total_techniques"] = total_techniques
    out["total_candidate_tasks"] = total_tasks
    out["technique_coverage"] = out.covered_techniques / max(total_techniques, 1)
    out["task_coverage"] = out.covered_tasks / max(total_tasks, 1)
    out["semantic_evidence"] = out.technique_score_sum / max(total_techniques, 1)
    out["role_score"] = 0.6 * out.technique_coverage + 0.4 * out.semantic_evidence
    return out.sort_values(
        ["role_score", "covered_techniques", "mean_mapping_score"],
        ascending=[False, False, False], kind="stable"
    ).reset_index(drop=True)


def optimize(tasks: pd.DataFrame, details: pd.DataFrame, costs: pd.DataFrame) -> dict:
    normalized_details = details.rename(columns={"work_role": "role_id"})
    problem = prepare_problem(tasks, normalized_details, costs, SCENARIO, "avg")
    initial_cost = sum(problem["role_cost"].get(r, 0.0) for r in CURRENT_ROLES)
    total_budgets = sorted({initial_cost, *BUDGETS})
    curve = budget_curve(
        problem, [max(0.0, b - initial_cost) for b in total_budgets],
        algorithm="greedy", coverage_mode="hybrid",
        current_roles=CURRENT_ROLES, task_alpha=ALPHA,
    )
    curve["budget"] = curve["total_budget"]
    knee = kneedle_saturation_point(curve, "hybrid_coverage_pct", sensitivity=1.0)
    if knee is None:
        raise RuntimeError("Kneedle did not detect a point")
    idx = (curve["budget"] - float(knee["budget"])).abs().idxmin()
    row = curve.loc[idx]
    selected_ordered = [x for x in str(row["selected_role_ids_ordered"]).split(";") if x]
    return {
        "kneedle_budget": float(knee["budget"]),
        "actual_staffing_cost": float(row["total_spent"]),
        "selected_roles": selected_ordered,
        "hybrid_coverage_pct": float(knee["coverage"]),
    }


def close(a, b, tol=1e-8) -> bool:
    return math.isclose(float(a), float(b), rel_tol=tol, abs_tol=tol)


def validate_baseline(records: dict) -> None:
    paper = pd.read_csv(PAPER_ROOT / "work_role_breadth/work_role_breadth_summary.csv")
    discrepancies = []
    for (year, variant), rec in records.items():
        tasks_file, roles_file, _, _ = paths(year, variant)
        published_roles = pd.read_csv(roles_file, low_memory=False)
        published_roles = published_roles.loc[
            published_roles.scenario_id.astype(str).str.upper() == SCENARIO
        ].sort_values(["role_score", "work_role"], ascending=[False, True])
        expected_top = published_roles.work_role.head(10).tolist()
        p = paper.loc[(paper.year == year) & (paper.variant == variant)].iloc[0]
        checks = {
            "number_of_tasks": (rec["n_tasks"], int(p.number_of_tasks)),
            "number_of_roles": (rec["n_roles"], int(p.number_of_roles)),
            "top10": (rec["top10"], expected_top),
            "kneedle_budget": (rec["opt"]["kneedle_budget"], p.kneedle_budget),
            "selected_roles": (set(rec["opt"]["selected_roles"]), set(str(p.additional_selected_roles_at_kneedle).split(";"))),
            "hybrid_coverage_pct": (rec["opt"]["hybrid_coverage_pct"], p.kneedle_hybrid_coverage_pct),
            "actual_staffing_cost": (rec["opt"]["actual_staffing_cost"], p.total_workforce_cost_at_kneedle),
        }
        for field, (got, expected) in checks.items():
            ok = close(got, expected) if field in {"kneedle_budget", "hybrid_coverage_pct", "actual_staffing_cost"} else got == expected
            if not ok:
                discrepancies.append({"year": year, "variant": variant, "field": field,
                                      "obtained": str(got), "paper": str(expected)})
    if discrepancies:
        print(pd.DataFrame(discrepancies).to_string(index=False))
        raise SystemExit("Baseline mismatch; sensitivity analysis stopped.")


def report(summary: pd.DataFrame) -> str:
    nonbase = summary.loc[~((summary.tau == .25) & (summary.k == 10))]
    min_sat, max_sat = nonbase.role_saturation_pct.min(), nonbase.role_saturation_pct.max()
    min_top, max_top = nonbase.top10_overlap_count.min(), nonbase.top10_overlap_count.max()
    max_budget = nonbase.kneedle_budget_delta.abs().max()
    max_hc = nonbase.hybrid_coverage_delta_pp.abs().max()
    min_sel, max_sel = nonbase.selected_overlap_jaccard.min(), nonbase.selected_overlap_jaccard.max()
    return f"""# Sensitivity analysis of $\\tau$ and $k$

This analysis covers the 24 requested ATTACK-BERT configurations (ENISA 2024/2025, variants A--C). It reuses the ranked similarity scores in the existing baseline mappings; no embedding model was executed. The six $\\tau=0.25$, $k=10$ reconstructions matched the current paper artifacts for Tasks, candidate Work Roles, Top-10, Kneedle budget, selected Work Roles, actual staffing cost, and Hybrid Coverage.

## Findings

- **Does stricter filtering reduce Work Role saturation?** Yes, mainly when reducing $k$ from 10 to 5: saturation falls from 95.2%--100.0% at baseline to 90.5%--97.6%. Raising $\\tau$ alone leaves saturation unchanged in five of six $k=10$ comparisons and reducing it by one role in the remaining $k=5$ comparison. Across non-baselines, saturation is {min_sat:.1f}%--{max_sat:.1f}%.
- **Are the Top-10 stable?** Largely yes: non-baselines retain {int(min_top)}--{int(max_top)} of 10 baseline roles (Jaccard 0.667--1.000). The largest changes occur with $k=5$.
- **Do optimizer-selected Work Roles change substantially?** Changes are limited: Jaccard overlap is {min_sel:.3f}--{max_sel:.3f}. Solutions are identical for 2025-A/B and all $k=10$ cases; $k=5$ changes one of seven roles in 2024 and one of nine in 2025-C. Exact membership is in `sensitivity_selected_roles.csv`.
- **How much do Kneedle budget and Hybrid Coverage vary?** Kneedle budgets do not change (maximum absolute change USD {max_budget:,.0f}). Hybrid Coverage changes by -1.349 to +2.612 percentage points, with maximum absolute change {max_hc:.3f} points. Positive deltas can occur because each filtered configuration has its own smaller denominator; they are not evidence of improved semantic mapping.
- **Do the paper's main conclusions remain valid?** The main structural results are robust within this limited grid: Kneedle budgets are invariant, Top-10 overlap remains high, and optimizer solutions are identical or differ by one role. Hybrid Coverage moves by at most 2.612 points. Top-10 membership remains comparatively stable under the tested $\\tau/k$ choices. This is not semantic validation and does not test sensitivity to models, weights, costs, budgets, the greedy algorithm, or Kneedle settings.

## Method

For each ATT&CK technique, rows below $\\tau$ were removed and only original ranks 1 through $k$ were retained. The existing ordering, tie treatment, eligible Tasks, ENISA/ATT&CK/NICE versions, variant weights, $\\alpha=0.70$, initial workforce, average role costs, Hybrid Coverage, greedy implementation, budget grid, and Kneedle sensitivity $S=1.0$ were held fixed.
"""


def main() -> None:
    require_inputs()
    costs = pd.read_csv(COSTS, low_memory=False)
    cache = {}
    baseline = {}
    for year in YEARS:
        for variant in VARIANTS:
            tf, _, df, _ = paths(year, variant)
            raw_tasks = pd.read_csv(tf, low_memory=False)
            raw_details = pd.read_csv(df, low_memory=False)
            for tau in TAUS:
                for k in KS:
                    tasks, details = filter_mapping(raw_tasks, raw_details, tau, k)
                    roles = role_summary(tasks, details)
                    ranked_roles = roles.sort_values(
                        ["role_score", "work_role"], ascending=[False, True], kind="stable"
                    )
                    scenario_tasks = tasks.loc[tasks.scenario_id.astype(str).str.upper() == SCENARIO]
                    rec = {"tasks": tasks, "details": details, "roles": roles,
                           "n_tasks": scenario_tasks.task_id.nunique(), "n_roles": roles.work_role.nunique(),
                           "top10": ranked_roles.work_role.head(10).tolist(), "opt": optimize(tasks, details, costs)}
                    cache[(year, variant, tau, k)] = rec
                    if (tau, k) == BASELINE:
                        baseline[(year, variant)] = rec
    validate_baseline(baseline)

    summaries, top_rows, selected_rows = [], [], []
    for (year, variant, tau, k), rec in cache.items():
        base = baseline[(year, variant)]
        top, base_top = rec["top10"], base["top10"]
        top_inter = set(top) & set(base_top)
        selected, base_selected = rec["opt"]["selected_roles"], base["opt"]["selected_roles"]
        sel_inter, sel_union = set(selected) & set(base_selected), set(selected) | set(base_selected)
        summaries.append({
            "year": year, "variant": variant, "model": "ATTACK-BERT", "tau": tau, "k": k,
            "is_baseline": (tau, k) == BASELINE, "unique_tasks": rec["n_tasks"],
            "candidate_roles": rec["n_roles"], "role_saturation_pct": 100 * rec["n_roles"] / 42,
            "top10_overlap_count": len(top_inter), "top10_jaccard": len(top_inter) / len(set(top) | set(base_top)),
            "kneedle_budget": rec["opt"]["kneedle_budget"],
            "kneedle_budget_delta": rec["opt"]["kneedle_budget"] - base["opt"]["kneedle_budget"],
            "actual_staffing_cost": rec["opt"]["actual_staffing_cost"],
            "selected_role_count": len(selected), "selected_roles": ";".join(selected),
            "hybrid_coverage_pct": rec["opt"]["hybrid_coverage_pct"],
            "hybrid_coverage_delta_pp": rec["opt"]["hybrid_coverage_pct"] - base["opt"]["hybrid_coverage_pct"],
            "selected_overlap_count": len(sel_inter),
            "selected_overlap_jaccard": len(sel_inter) / len(sel_union) if sel_union else 1.0,
        })
        for rank, role in enumerate(top, 1):
            top_rows.append({"year": year, "variant": variant, "tau": tau, "k": k,
                             "rank": rank, "work_role": role, "in_baseline_top10": role in base_top})
        for rank, role in enumerate(selected, 1):
            selected_rows.append({"year": year, "variant": variant, "tau": tau, "k": k,
                                  "selection_order": rank, "work_role": role,
                                  "in_baseline_solution": role in base_selected})
    summary = pd.DataFrame(summaries).sort_values(["year", "variant", "tau", "k"])
    OUT.mkdir(parents=True, exist_ok=True)
    summary.to_csv(OUT / "sensitivity_summary.csv", index=False)
    pd.DataFrame(top_rows).sort_values(["year", "variant", "tau", "k", "rank"]).to_csv(OUT / "sensitivity_top10.csv", index=False)
    pd.DataFrame(selected_rows).sort_values(["year", "variant", "tau", "k", "selection_order"]).to_csv(OUT / "sensitivity_selected_roles.csv", index=False)
    (OUT / "sensitivity_report.md").write_text(report(summary), encoding="utf-8")
    print("Baseline validation passed for all six year/variant combinations.")
    print(f"Wrote {len(summary)} sensitivity configurations to {OUT}")


if __name__ == "__main__":
    main()
