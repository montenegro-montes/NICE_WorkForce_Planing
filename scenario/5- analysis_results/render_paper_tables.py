#!/usr/bin/env python3
"""Render the data-derived tables in the active revision from archived results."""

from __future__ import annotations

import argparse
import csv
import json
import os
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
import shutil
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]
SCENARIO = ROOT / "scenario"
INPUT = SCENARIO / "output"
OUT = Path(os.environ.get("REPRODUCE_OUTPUT_DIR", INPUT))
ARCHIVE = ROOT / "latex/Revision/claude_review/revision_COSE-D-26-05608.zip"
ARCHIVE_PREFIX = "revision_COSE-D-26-05608/analysis/"
FRAGMENTS = OUT / "latex_tables"
TEMPLATES = SCENARIO / "table_templates"
END = r" \\"  # LaTeX row terminator


def read_rows(path: Path, archived_name: str | None = None) -> list[dict[str, str]]:
    if path.exists():
        with path.open(encoding="utf-8-sig", newline="") as stream:
            return list(csv.DictReader(stream))
    if archived_name:
        with ZipFile(ARCHIVE) as archive:
            text = archive.read(ARCHIVE_PREFIX + archived_name).decode("utf-8-sig")
        return list(csv.DictReader(text.splitlines()))
    raise FileNotFoundError(path)


def f(row: dict[str, str], key: str) -> float:
    return float(row[key])


def two_decimals(value: str) -> str:
    return str(Decimal(value).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def interval(values: list[float], digits: int = 0) -> str:
    lo, hi = min(values), max(values)
    return f"{lo:.{digits}f}" if round(lo, digits) == round(hi, digits) else f"{lo:.{digits}f}--{hi:.{digits}f}"


def latex_text(value: str) -> str:
    for old, new in (("\\", r"\textbackslash{}"), ("&", r"\&"), ("%", r"\%"),
                     ("_", r"\_"), ("#", r"\#"), ("$", r"\$")):
        value = value.replace(old, new)
    return value


def task_table() -> str:
    variants = {}
    for variant in "ABC":
        path = INPUT / f"all_models/2024/tasks/scenario_tasks_2024_{variant}_attack_bert.csv"
        rows = [r for r in read_rows(path) if r["scenario_id"] == "RANSOMWARE" and r["attack_id"] == "T1485"]
        variants[variant] = {r["task_id"]: r for r in rows}
    ranked = sorted(variants["A"].values(), key=lambda r: int(r["selection_rank"]))[:10]
    lines = []
    for row in ranked:
        cells = []
        for variant in "ABC":
            match = variants[variant].get(row["task_id"])
            cells.append(f'{float(match["similarity_score"]):.4f} ({int(match["selection_rank"])})' if match else "--")
        lines.append(f'{row["task_id"]} & {latex_text(row["task_description"])} & ' + " & ".join(cells) + END)
    return "\n".join(lines)


def role_table() -> str:
    cols = []
    for variant in "ABC":
        path = INPUT / f"all_models/2024/roles/enisa_roles_2024_{variant}_attack_bert.csv"
        rows = [r for r in read_rows(path) if r["scenario_id"] == "RANSOMWARE"]
        cols.append(sorted(rows, key=lambda r: (-f(r, "role_score"), r["work_role"]))[:10])
    return "\n".join(
        f'{rank + 1} & ' + " & ".join(
            rf'\texttt{{{col[rank]["work_role"]}}} ({f(col[rank], "role_score_norm"):.2f})'
            for col in cols) + END
        for rank in range(10)
    )


def breadth() -> list[dict[str, str]]:
    rows = read_rows(OUT / "work_role_breadth/work_role_breadth_summary.csv")
    return sorted((r for r in rows if r["model"] == "ATTACK-BERT"),
                  key=lambda r: (int(r["year"]), r["variant"]))


def budget_table() -> str:
    lines = []
    for r in breadth():
        if r["year"] == "2025" and r["variant"] == "A":
            lines.append(r"\midrule")
        additional = int(r["additional_selected_role_count_at_kneedle"])
        gain = f(r, "kneedle_hybrid_coverage_pct") - f(r, "initial_hybrid_coverage_pct")
        lines.append(
            f'{r["year"]} & {r["variant"]} & {f(r, "kneedle_budget") / 1e6:.2f} & '
            f'{f(r, "total_workforce_cost_at_kneedle"):,.0f} & {additional + 2} (+{additional}) & '
            f'{f(r, "kneedle_hybrid_coverage_pct"):.1f} & {gain:.1f} & '
            f'{f(r, "kneedle_marginal_hybrid_rowi_per_100k_actual_spend"):.2f}' + END
        )
    return "\n".join(lines)


def audit_table() -> str:
    path = OUT / "analysis_results/reproduced_judge_metrics.csv"
    rows = read_rows(path)
    by_key = {(r["embedding"], r["variant"], r["criterion"]): r for r in rows}
    metrics = [("P@1", "p_at_1"), ("P@3", "p_at_3"), ("P@5", "p_at_5"),
               ("P@10", "p_at_10"), ("Hit@5", "hit_at_5"),
               ("Hit@10", "hit_at_10"), ("MRR@10", "mrr_at_10")]
    lines = []
    for criterion, title in (("strict", r"\textsc{Relevant} only"),
                             ("inclusive", r"\textsc{Relevant} + \textsc{Uncertain}")):
        if lines:
            lines.append(r"\midrule")
        lines.append(r"\multicolumn{7}{l}{\textit{" + title + r"}} \\")
        for label, key in metrics:
            values = [f(by_key[(model, variant, criterion)], key)
                      for model in ("ATTACK-BERT", "MiniLM") for variant in "ABC"]
            lines.append(label + " & " + " & ".join(f"{v:.3f}" for v in values) + END)
    return "\n".join(lines)


def null_table() -> str:
    path = OUT / "analysis_results/revision_analyses/saturation_null.csv"
    by_variant = {r["variant"]: r for r in read_rows(path, "saturation_null.csv")}
    keys = [
        ("Roles recovered, obs.\\ (2024/2025)", lambda r: f'{int(f(r,"obs_roles_2024"))}/{int(f(r,"obs_roles_2025"))}'),
        ("Roles recovered, null mean", lambda r: f'{f(r,"null_roles_mean"):.1f}'),
        ("Top-10 overlap, observed", lambda r: str(int(f(r, "obs_top10_overlap")))),
        ("Top-10 overlap, null mean", lambda r: f'{f(r,"null_overlap_mean"):.1f}'),
        (r"$P(\text{null} \geq \text{obs.})$", lambda r: two_decimals(r["p_null_overlap_ge_obs"])),
        ("Top-5 overlap, observed", lambda r: str(int(f(r, "obs_top5_overlap")))),
        ("Top-5 overlap, null mean", lambda r: f'{f(r,"null_top5_mean"):.1f}'),
        (r"$P(\text{null} \geq \text{obs.})$", lambda r: two_decimals(r["p_null_top5_ge_obs"])),
        ("Obs.\\ Top-10 in null Top-10", lambda r: f'{f(r,"null_vs_obs2024_top10_mean"):.1f}'),
    ]
    lines = []
    for i, (label, render) in enumerate(keys):
        if i in (2, 5, 8):
            lines.append(r"\addlinespace")
        lines.append(label + " & " + " & ".join(render(by_variant[v]) for v in "ABC") + END)
    return "\n".join(lines)


def sensitivity_table() -> str:
    rows = read_rows(OUT / "analysis_results/sensitivity_tau_k/sensitivity_summary.csv")
    lines = []
    for tau, k in ((.25, 10), (.35, 10), (.25, 5), (.35, 5)):
        group = [r for r in rows if f(r, "tau") == tau and int(r["k"]) == k]
        if len(group) != 6:
            raise ValueError(f"Expected six sensitivity rows for {tau}, {k}; got {len(group)}")
        tasks = interval([f(r, "unique_tasks") for r in group])
        top = interval([f(r, "top10_overlap_count") for r in group])
        deltas = [f(r, "hybrid_coverage_delta_pp") for r in group]
        delta = "0.00" if (tau, k) == (.25, 10) else rf'\([{min(deltas):+.2f},\,{max(deltas):+.2f}]\)'
        setting = "Baseline" if (tau, k) == (.25, 10) else "Alternative"
        lines.append(f"{setting} & {tau:.2f} & {k} & {tasks} & {top} & {delta}" + END)
    return "\n".join(lines)


def cost_table() -> str:
    path = OUT / "analysis_results/revision_analyses/cost_montecarlo_summary.csv"
    summary = read_rows(path, "cost_montecarlo_summary.csv")
    base = {(r["year"], r["variant"]): r for r in breadth()}
    lines = []
    for r in summary:
        year, variant = r["cfg"].split("-")
        budget = f(base[(year, variant)], "kneedle_budget") / 1e6
        lines.append(
            f'{r["cfg"]} & {f(r,"knee_med") / 1e6:.2f} '
            f'[{f(r,"knee_p5") / 1e6:.2f}--{f(r,"knee_p95") / 1e6:.2f}] & '
            f'{f(r,"n_med"):.0f} [{f(r,"n_min"):.0f}--{f(r,"n_max"):.0f}] & '
            f'{f(r,"hc_p5"):.1f}--{f(r,"hc_p95"):.1f} & {budget:.2f} & '
            f'{f(r,"jacc_mean"):.2f} ({f(r,"jacc_p5"):.2f}) & '
            f'{f(r,"hcfix_p5"):.1f}--{f(r,"hcfix_p95"):.1f}' + END
        )
    return "\n".join(lines)


def parameter_table() -> str:
    rows = read_rows(OUT / "analysis_results/parameter_sensitivity/parameter_sensitivity_results.csv")
    lines = []
    for alpha in (.50, .70, .90):
        group = [r for r in rows if r["analysis"] == "alpha" and f(r, "parameter_value") == alpha]
        if len(group) != 6:
            raise ValueError(f"Expected six alpha rows for {alpha}; got {len(group)}")
        budget = interval([f(r, "kneedle_budget") / 1e6 for r in group], 2)
        roles = interval([f(r, "additional_role_count") for r in group])
        coverage = interval([f(r, "hybrid_coverage_pct_common_alpha_070") for r in group], 1)
        label = rf'\makecell[c]{{\textbf{{{alpha:.2f}}}\\\textbf{{Baseline}}}}' if alpha == .70 else f"{alpha:.2f}"
        lines.append(f"{label} & {budget} & {roles} & {coverage}" + END)
    lines += [r"\midrule", r"\multicolumn{4}{c}{\textbf{Work Role ranking coefficient}} \\",
              r"\midrule", r"\(\lambda\) & Top-10 & \(\Delta_{\mathrm{pos}}@5\) & \(\Delta_{\mathrm{set}}@5\) \\",
              r"\midrule"]
    for lam in (.40, .60, .80):
        group = [r for r in rows if r["analysis"] == "lambda" and f(r, "parameter_value") == lam]
        if len(group) != 6:
            raise ValueError(f"Expected six lambda rows for {lam}; got {len(group)}")
        top = interval([f(r, "top10_overlap_vs_lambda_060") for r in group]) + "/10"
        positions = interval([f(r, "top5_position_changes") for r in group])
        # Set change is half the symmetric difference between the two Top-5 sets.
        changes = []
        for r in group:
            before = set(r["base_top5"].split(";"))
            after = set(r["tested_top5"].split(";"))
            changes.append(float(len(before - after)))
        membership = interval(changes)
        label = rf'\makecell[c]{{\textbf{{{lam:.2f}}}\\\textbf{{Baseline}}}}' if lam == .60 else f"{lam:.2f}"
        lines.append(f"{label} & {top} & {positions} & {membership}" + END)
    return "\n".join(lines)


def judge_kappa_table() -> str:
    path = OUT / "analysis_results/llm_judges/judge_kappa.csv"
    pairs = read_rows(path)
    names = ("GPT-5.6 Sol", "GPT-6.2 Astra", "Claude Sonnet 5.5", "Gemini 4 Neon")
    short = ("GPT-5.6 Sol", "GPT-6.2 Astra", "Claude", "Gemini")
    lookup = {(r["judge_a"], r["judge_b"]): r for r in pairs}
    lines = []
    for i, label in enumerate(short):
        cells = []
        for j in range(len(names)):
            if i == j:
                cells.append("--")
            elif i < j:
                cells.append(two_decimals(lookup[(names[i], names[j])]["kappa_3"]))
            else:
                cells.append(two_decimals(lookup[(names[j], names[i])]["kappa_strict"]))
        lines.append(label + " & " + " & ".join(cells) + END)
    return "\n".join(lines)


def bridge_judges_table() -> str:
    path = OUT / "analysis_results/llm_judges/bridge_judge_rates.csv"
    lookup = {(r["judge"], r["kind"], r["proposed"]): r for r in read_rows(path)}
    lines = []
    for judge in ("GPT-6.2 Astra", "Claude Sonnet 5.5", "Gemini 4 Neon"):
        cells = []
        for kind in ("role", "task"):
            for proposed in ("1", "0"):
                row = lookup[(judge, kind, proposed)]
                if int(row["pairs"]) != 40:
                    raise ValueError("Bridge table expects 40 pairs per cell")
                rounded = Decimal(row["strict_yes_pct"]).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
                cells.append(f"{rounded}\\%")
        lines.append(judge + " & " + " & ".join(cells) + END)
    return "\n".join(lines)


TABLES = {
    "t1485-top10": task_table,
    "top10_work_roles": role_table,
    "ransomware_budget_results": budget_table,
    "mapping_audit": audit_table,
    "null_model": null_table,
    "sensitivity_tau_k": sensitivity_table,
    "parameter_sensitivity": parameter_table,
    "cost_uncertainty": cost_table,
}
EXTRA_TABLES = {"judge_kappa": judge_kappa_table, "bridge_judges": bridge_judges_table}


def install_inputs(manuscript: Path) -> None:
    original = manuscript.read_text(encoding="utf-8")
    updated = original
    names = list(TABLES)
    if "pruebaNueva" in manuscript.name:
        names.extend(EXTRA_TABLES)
    for name in names:
        fragment_name = "null_model_bridge" if name == "null_model" and "pruebaNueva" in manuscript.name else name
        old_reference = rf"\input{{generated_tables/{name}.tex}}"
        replacement = rf"\input{{../../scenario/output/latex_tables/{fragment_name}.tex}}"
        if old_reference in updated:
            updated = updated.replace(old_reference, replacement)
            continue
        if fragment_name != name:
            previous_reference = rf"\input{{../../scenario/output/latex_tables/{name}.tex}}"
            if previous_reference in updated:
                updated = updated.replace(previous_reference, replacement)
                continue
        if replacement in updated:
            continue
        label = rf"\label{{tab:{name}}}"
        at = updated.find(label)
        if at < 0:
            raise ValueError(f"Missing {label} in {manuscript}")
        start = updated.find(r"\begin{tabular}", at)
        end = updated.find(r"\end{tabular}", start)
        if start < 0 or end < 0:
            raise ValueError(f"Cannot isolate tabular for {label}")
        end += len(r"\end{tabular}")
        if updated[start:end].strip() == replacement:
            continue
        updated = updated[:start] + replacement + updated[end:]
    if updated != original:
        backup = manuscript.with_suffix(manuscript.suffix + ".before_generated_tables")
        if not backup.exists():
            shutil.copy2(manuscript, backup)
        manuscript.write_text(updated, encoding="utf-8")


def complete_tabular(name: str, rows: str, template: str = "main_revised.tex") -> str:
    fragment_name = "null_model_bridge" if name == "null_model" and template == "main_revised_pruebaNueva.tex" else name
    existing = FRAGMENTS / f"{fragment_name}.tex"
    if existing.exists():
        table = existing.read_text(encoding="utf-8")
    else:
        table = (TEMPLATES / f"{fragment_name}.tex").read_text(encoding="utf-8")
    first_rule = table.find(r"\midrule") + len(r"\midrule")
    last_rule = table.rfind(r"\bottomrule")
    if first_rule < len(r"\midrule") or last_rule < first_rule:
        raise ValueError(f"Cannot find table rules for {name}")
    return table[:first_rule] + "\n" + rows + "\n" + table[last_rule:] + "\n"


def bridge_rows() -> str:
    path = OUT / "analysis_results/llm_bridge_null.json"
    values = json.loads(path.read_text(encoding="utf-8"))
    if values["draws"] != 1000 or values["seed"] != 7:
        raise ValueError("The paper requires 1000 bridge null draws with seed 7")
    rows = [r"\addlinespace"]
    for k, label in ((10, "Top-10"), (5, "Top-5")):
        observed = values[f"observed_top{k}_overlap"]
        mean = values[f"null_top{k}_mean"]
        p = values[f"p_null_top{k}_ge_observed"]
        precision = 3 if k == 10 else 2
        rows.append(
            rf'{{\color{{violet}}LLM-bridge {label} overlap: observed / null mean / $P$}}'
            + rf' & \multicolumn{{3}}{{c}}{{\color{{violet}}{observed} / {mean:.1f} / {p:.{precision}f}}}' + END
        )
    return "\n".join(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Validate inputs and render without writing")
    parser.add_argument("--install", action="store_true", help="Replace the manual table rows with LaTeX inputs")
    args = parser.parse_args()
    rendered = {name: complete_tabular(name, render()) for name, render in TABLES.items()}
    rendered["null_model_bridge"] = complete_tabular(
        "null_model", null_table() + "\n" + bridge_rows(),
        template="main_revised_pruebaNueva.tex",
    )
    rendered.update({name: complete_tabular(name, render(), template="main_revised_pruebaNueva.tex")
                     for name, render in EXTRA_TABLES.items()})
    if not args.check:
        FRAGMENTS.mkdir(parents=True, exist_ok=True)
        for name, value in rendered.items():
            (FRAGMENTS / f"{name}.tex").write_text(value, encoding="utf-8")
        if args.install:
            for manuscript in (ROOT / "latex/Revision/main_revised.tex",
                               ROOT / "latex/Revision/main_revised_pruebaNueva.tex"):
                install_inputs(manuscript)
    print(f"Rendered {len(rendered)} table fragments from archived results")


if __name__ == "__main__":
    main()
