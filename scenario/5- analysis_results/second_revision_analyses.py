#!/usr/bin/env python3
"""Judge-label analyses for the second revision (COSE-D-26-05608R1).

  A  Ranking and plan using only pairs that GPT-6.2 Astra and Claude both label RELEVANT
  B  Effect of changing the judge prompt (agreement and precision)

The remaining analyses of the second revision (size-only and random plans, staffing,
cost confidence, correlated costs, reference team and role-first case study) are in
second_revision/revision2_analyses.ipynb.

Nothing is downloaded and no model is called. The labels of the second prompt are in
llm-annotation/05_judges/judge_1048_pairs_embedding/prompt_variation/:
    batchA_part1..4.csv   the 1,048 pairs already labelled with the first prompt
    batchB_part1..2.csv   the remaining 305 ATTACK-BERT pairs of the 2024 scenario
    {astra,claude}_{A,B}.csv   answers of GPT-6.2 Astra and Claude (columns: id,label)
With both batches, every retrieved pair of the 2024 ransomware scenario is labelled.

Run from the repository root:
    PYTHONHASHSEED=0 scenario/.venv/bin/python \
        "scenario/5- analysis_results/second_revision_analyses.py"
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--parts", default="AB", help="parts to run")
parser.add_argument("--output-dir", type=Path, default=None)
args = parser.parse_args()
PARTS = set(args.parts.upper())

ROOT = HERE.parents[1]
OUTPUT = (args.output_dir
          or ROOT / "scenario/output/analysis_results/second_revision").resolve()
OUTPUT.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(ROOT / "web-force"))
import threat_budget_coverage as T  # noqa: E402
import frameworkNice as F  # noqa: E402

DATA = ROOT / "scenario/data"
MAPPINGS = ROOT / "scenario/output/all_models"
JUDGES = ROOT / "llm-annotation/05_judges/judge_1048_pairs_embedding"
AUDIT = (ROOT / "scenario/output/analysis_results/attack_nice_embedding_variant_comparison"
         / "chatgpt 5.6/variant_comparison_candidates_evaluated.csv")
INIT = ["DD-WRL-004", "DD-WRL-006"]
GRID = [x * 1e5 for x in range(1, 11)] + [1e6 + 2.5e5 * i for i in range(1, 17)]
CASE_STUDY = {"PD-WRL-005", "IN-WRL-002", "OG-WRL-008", "IO-WRL-005",
              "PD-WRL-001", "IO-WRL-006", "IO-WRL-004"}
CONFIGS = [(y, v) for y in (2024, 2025) for v in "ABC"]
LAMBDA, ALPHA = 0.6, 0.7
SUMMARY: list[str] = ["# Second revision analyses", ""]


# ------------------------------------------------------------------ helpers
def report(title: str, frame: pd.DataFrame, name: str, note: str = "") -> None:
    frame.to_csv(OUTPUT / f"{name}.csv", index=False)
    text = frame.to_string(index=False)
    print(f"\n=== {title}\n{text}")
    SUMMARY.extend([f"## {title}", ""])
    if note:
        SUMMARY.extend([note, ""])
    SUMMARY.extend(["```", text, "```", ""])


def read(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def ids(roles) -> str:
    return ";".join(sorted(roles))


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a | b else 1.0


COSTS = pd.read_csv(DATA / "role_costs.csv").set_index("role_id")
AVG_COST = {r: float(c) for r, c in COSTS["cost_avg"].items()}
META = {r: {"role_name": COSTS.loc[r, "role_name"]} for r in COSTS.index}

_nice = json.load((DATA / "v2-2-0_nf_components.json").open(encoding="utf-8"))
_nodes = F.build_node_index(_nice["elements"])
_adj = F.build_adjacency(F.build_edges(_nice, _nodes))
ROLES = sorted(e["element_identifier"] for e in _nice["elements"]
               if e["element_type"] == "work_role")
ROLE_TASKS = {r: set(F.role_coverage(r, _adj, _nodes)["tasks"]) for r in ROLES}
TASK_ROLES: dict[str, set[str]] = defaultdict(set)
for _r, _ts in ROLE_TASKS.items():
    for _t in _ts:
        TASK_ROLES[_t].add(_r)


def files(year: int, var: str) -> tuple[Path, Path, Path]:
    base = MAPPINGS / str(year)
    return (base / "tasks" / f"scenario_tasks_{year}_{var}_attack_bert.csv",
            base / "roles" / f"enisa_roles_{year}_{var}_attack_bert_details.csv",
            DATA / "role_costs.csv")


def scenario_mapping(year: int, var: str) -> dict[str, dict[str, tuple[float, float]]]:
    """technique -> {task: (score, weighted score)} for the ransomware scenario.

    The Work Role ranking uses the score. The optimizer uses the score multiplied by the
    `weight` column, as in threat_budget_coverage.prepare_problem.
    """
    df = pd.read_csv(files(year, var)[0], low_memory=False)
    df = df[df["scenario_id"].astype(str).str.strip().str.upper() == "RANSOMWARE"]
    out: dict[str, dict[str, tuple[float, float]]] = defaultdict(dict)
    for a, t, s, w in zip(df["attack_id"], df["task_id"], df["similarity_score"], df["weight"]):
        a, t, s = str(a).strip(), str(t).strip(), float(s)
        out[a][t] = max(out[a].get(t, (0.0, 0.0)), (s, s * float(w)))
    return dict(out)


def make_problem(mapping: dict[str, dict[str, tuple[float, float]]], techniques=None) -> dict:
    """Build the optimizer input from a (technique, Task, score) mapping.

    techniques: denominator of Technique Coverage (default: techniques with a Task).
    """
    weights: dict[str, float] = {}
    task_techs: dict[str, set[str]] = defaultdict(set)
    for a, tasks in mapping.items():
        for t, (_, weighted) in tasks.items():
            weights[t] = max(weights.get(t, 0.0), weighted)
            task_techs[t].add(a)
    role_tasks: dict[str, set[str]] = defaultdict(set)
    role_techs: dict[str, set[str]] = defaultdict(set)
    for t in weights:
        for r in TASK_ROLES.get(t, ()):
            role_tasks[r].add(t)
            role_techs[r] |= task_techs[t]
    all_techs = set(techniques) if techniques is not None else set(mapping)
    covered = set().union(*role_tasks.values()) if role_tasks else set()
    covered_techs = set().union(*role_techs.values()) if role_techs else set()
    return dict(scenario_id="RANSOMWARE", scenario_name="Ransomware",
                all_tasks=set(weights), all_techniques=all_techs, task_weights=weights,
                role_tasks=dict(role_tasks), role_techniques=dict(role_techs),
                role_cost=dict(AVG_COST), metadata=META,
                missing_task_role_mappings=sorted(set(weights) - covered),
                unreachable_techniques=sorted(all_techs - covered_techs),
                missing_cost_roles=[], excluded_roles=[], cost_scenario="avg")


def init_cost(p: dict) -> float:
    return sum(p["role_cost"][r] for r in INIT)


def plan(p: dict, total: float) -> tuple[list[str], float, float]:
    """Greedy plan at a total budget: added roles in order, Hybrid Coverage, total cost."""
    res = T.optimize_greedy(p, max(0.0, total - init_cost(p)), "hybrid", INIT, ALPHA)
    return ([d["role_id"] for d in res.selected_roles],
            res.final_hybrid_coverage_pct, res.spent_budget + init_cost(p))


def knee(p: dict, grid=GRID) -> float | None:
    """Diminishing-returns (Kneedle) total budget, as in revision_analyses.py."""
    ic = init_cost(p)
    totals = sorted({ic, *[b for b in grid if b >= ic]})
    curve = T.budget_curve(p, [t - ic for t in totals], algorithm="greedy",
                           coverage_mode="hybrid", current_roles=INIT, task_alpha=ALPHA)
    curve["budget"] = curve["budget"] + ic
    if curve["hybrid_coverage_pct"].nunique() < 3:
        return None
    k = T.kneedle_saturation_point(curve, "hybrid_coverage_pct")
    return None if k is None else k["budget"]


def plan_columns(prefix: str, p: dict, budget: float | None, reference: set[str]) -> dict:
    """Describe the plan at `budget` and compare its added roles with `reference`."""
    if budget is None:
        return {f"{prefix}_budget": np.nan, f"{prefix}_n": np.nan, f"{prefix}_hc": np.nan,
                f"{prefix}_cost": np.nan, f"{prefix}_shared": np.nan,
                f"{prefix}_jaccard": np.nan, f"{prefix}_roles": "no knee detected"}
    order, hc, cost = plan(p, budget)
    return {f"{prefix}_budget": budget, f"{prefix}_n": len(order), f"{prefix}_hc": round(hc, 2),
            f"{prefix}_cost": cost, f"{prefix}_shared": len(set(order) & reference),
            f"{prefix}_jaccard": round(jaccard(set(order), reference), 3),
            f"{prefix}_roles": ";".join(order)}


def ranking(mapping: dict[str, dict[str, tuple[float, float]]],
            n_tech: int) -> list[tuple[str, float]]:
    """Work Role score (lambda = 0.6), ordered as in map_to_roles.py."""
    best: dict[str, dict[str, float]] = defaultdict(dict)
    for a, ts in mapping.items():
        for t, (s, _) in ts.items():
            for r in TASK_ROLES.get(t, ()):
                best[r][a] = max(best[r].get(a, 0.0), s)
    scored = []
    for r, ev in best.items():
        total = sum(ev[a] for a in sorted(ev))
        score = LAMBDA * len(ev) / n_tech + (1 - LAMBDA) * total / n_tech
        scored.append((r, score, len(ev), total / len(ev)))
    scored.sort(key=lambda x: (-round(x[1], 12), -x[2], -round(x[3], 12), x[0]))
    return [(r, s) for r, s, _, _ in scored]


def top(rank: list[tuple[str, float]], k: int = 10) -> list[str]:
    return [r for r, _ in rank[:k]]


# ------------------------------------------------ baseline check (always run)
MAPS = {c: scenario_mapping(*c) for c in CONFIGS}
PROBLEMS, KNEES, PLANS, RANKS = {}, {}, {}, {}
rows = []
for year, var in CONFIGS:
    key = (year, var)
    s, tr, rc = T.load_inputs(*files(year, var))
    ref = T.prepare_problem(s, tr, rc, "RANSOMWARE", cost_scenario="avg")
    p = make_problem(MAPS[key])
    if (p["all_tasks"] != ref["all_tasks"] or p["all_techniques"] != ref["all_techniques"]
            or p["role_tasks"] != ref["role_tasks"]
            or p["role_techniques"] != ref["role_techniques"]
            or any(abs(p["task_weights"][t] - w) > 1e-9
                   for t, w in ref["task_weights"].items())):
        raise SystemExit(f"Baseline problem not reproduced for {key}; stop and report this")
    PROBLEMS[key] = ref
    KNEES[key] = knee(ref)
    if KNEES[key] is None:
        raise SystemExit(f"No baseline knee for {key}; stop and report this")
    PLANS[key] = plan(ref, KNEES[key])
    RANKS[key] = ranking(MAPS[key], len(MAPS[key]))
    stored = pd.read_csv(MAPPINGS / str(year) / "roles"
                         / f"enisa_roles_{year}_{var}_attack_bert.csv")
    stored = stored[stored["scenario_id"].astype(str).str.upper() == "RANSOMWARE"]
    stored = stored.sort_values("role_score", ascending=False)["work_role"].tolist()[:10]
    if set(stored) != set(top(RANKS[key])):
        raise SystemExit(f"Baseline Top-10 not reproduced for {key}; stop and report this")
    rows.append(dict(year=year, variant=var, knee=KNEES[key], n_added=len(PLANS[key][0]),
                     hc=round(PLANS[key][1], 2), cost=PLANS[key][2],
                     roles=";".join(PLANS[key][0]), top10=";".join(top(RANKS[key]))))
if set(PLANS[(2024, "A")][0]) != CASE_STUDY or KNEES[(2024, "A")] != 1.25e6:
    raise SystemExit("The 2024-A plan differs from the seven roles in the paper; stop here")
report("Baseline check (must match Tables 6 and 7 of the paper)", pd.DataFrame(rows), "baseline")


# ------------------------------------------------------- judge labels (A, B)
VALID = {"RELEVANT", "UNCERTAIN", "NOT_RELEVANT"}
PAIRS: list[tuple[str, str]] = []
PASS1: dict[str, list[str]] = {}
PASS2: dict[str, list[str]] = {}
PROMPT2: dict[str, list[str]] = {}
SCREENING: list[str] = []  # labels of the original judge, GPT-5.6 Sol
PROMPT2_ALL: dict[tuple[str, str], tuple[str, str]] = {}  # pair -> (GPT, Claude), A and B


def load_judges() -> None:
    source = read(JUDGES / "second_judge_labels.csv")
    gpt = read(JUDGES / "chatgpt_pares_paper.csv")
    if len(source) != 1048 or [r["case_id"] for r in gpt] != [r["case_id"] for r in source]:
        raise SystemExit("Judge files are not aligned")
    PAIRS.extend((r["attack_id"].strip(), r["nice_task_id"].strip()) for r in source)
    if len(set(PAIRS)) != len(PAIRS):
        raise SystemExit("Repeated (technique, Task) pairs in the judge files")
    PASS1["GPT"] = [r["label"].strip() for r in gpt]
    PASS1["Claude"] = [r["judge2_label"].strip() for r in source]
    idmap = read(JUDGES / "repeat_1048/idmap_NO_ENVIAR.csv")

    def by_original(path: Path) -> list[str]:
        answers = {r["id"].strip(): r["label"].strip().upper().replace(" ", "_").replace("-", "_")
                   for r in read(path)}
        labels = [""] * len(source)
        for r in idmap:
            labels[int(r["orig_index"])] = answers.get(r["new_id"].strip(), "")
        bad = sum(x not in VALID for x in labels)
        if bad:
            raise SystemExit(f"{path}: {bad} missing or invalid labels")
        return labels

    PASS2["GPT"] = by_original(JUDGES / "repeat_1048/chatgpt_repeat.csv")
    PASS2["Claude"] = by_original(JUDGES / "repeat_1048/claude_repeat.csv")
    SCREENING.extend(r["judge1_label"].strip() for r in source)

    folder = JUDGES / "prompt_variation"
    answers: dict[str, dict[tuple[str, str], str]] = {"GPT": {}, "Claude": {}}
    for batch, parts, size in (("A", 4, 1048), ("B", 2, 305)):
        sent = [r for k in range(1, parts + 1) for r in read(folder / f"batch{batch}_part{k}.csv")]
        pairs = [(r["attack_id"].strip(), r["nice_task_id"].strip()) for r in sent]
        if len(pairs) != size or len(set(pairs)) != size:
            raise SystemExit(f"Batch {batch}: expected {size} different pairs")
        for judge, name in (("GPT", "astra"), ("Claude", "claude")):
            got = read(folder / f"{name}_{batch}.csv")
            if [r["id"] for r in got] != [r["id"] for r in sent]:
                raise SystemExit(f"{name}_{batch}.csv does not follow the order of the batch")
            labels = [r["label"].strip() for r in got]
            if not set(labels) <= VALID:
                raise SystemExit(f"{name}_{batch}.csv has invalid labels")
            answers[judge].update(zip(pairs, labels))
    if not set(PAIRS) <= set(answers["GPT"]):
        raise SystemExit("Batch A does not contain the 1,048 original pairs")
    for judge in answers:
        PROMPT2[judge] = [answers[judge][pair] for pair in PAIRS]
    PROMPT2_ALL.update({pair: (label, answers["Claude"][pair])
                        for pair, label in answers["GPT"].items()})


def kappa(a: list[str], b: list[str], strict: bool = False) -> float:
    if strict:
        a = [str(x == "RELEVANT") for x in a]
        b = [str(x == "RELEVANT") for x in b]
    n = len(a)
    ca, cb = Counter(a), Counter(b)
    observed = sum(x == y for x, y in zip(a, b)) / n
    expected = sum(ca[x] * cb[x] for x in ca) / n ** 2
    return (observed - expected) / (1 - expected) if expected < 1 else 1.0


if PARTS & {"A", "B"}:
    load_judges()

# ------------------------------------------------ A. pairs both judges accept
if "A" in PARTS:
    # Each label set maps a pair to the labels of (GPT, Claude). The first three cover the same
    # 50 techniques; the last one also covers the rest of the 2024 scenario.
    label_sets = {name: dict(zip(PAIRS, zip(labels["GPT"], labels["Claude"])))
                  for name, labels in (("prompt 1, first pass", PASS1),
                                       ("prompt 1, second pass", PASS2),
                                       ("prompt 2, same techniques", PROMPT2))}
    label_sets["prompt 2, all labelled"] = PROMPT2_ALL
    rows = []
    for var in "ABC":
        merged = {a: dict(ts) for a, ts in MAPS[(2024, var)].items()}
        for a, ts in MAPS[(2025, var)].items():
            merged.setdefault(a, {}).update(
                {t: max(s, merged.get(a, {}).get(t, (0.0, 0.0))) for t, s in ts.items()})
        for scope, full in (("2024", MAPS[(2024, var)]), ("2025", MAPS[(2025, var)]),
                            ("all labelled", merged)):
            base_year = 2025 if scope == "2025" else 2024
            reference = set(PLANS[(base_year, var)][0])
            budget = KNEES[(base_year, var)]
            for set_name, labels in label_sets.items():
                labelled_techs = {a for a, _ in labels}
                subset = {a: ts for a, ts in full.items() if a in labelled_techs}
                n_tech = len(subset)
                if not subset:
                    continue
                sub_problem = make_problem(subset)
                sub_rank = top(ranking(subset, n_tech))
                sub_plan = set(plan(sub_problem, budget)[0])
                keep = {pair for pair, given in labels.items()
                        if given == ("RELEVANT", "RELEVANT")}
                strict = {a: {t: s for t, s in ts.items() if (a, t) in keep}
                          for a, ts in subset.items()}
                strict = {a: ts for a, ts in strict.items() if ts}
                row = dict(scope=scope, variant=var, labels=set_name, techniques=n_tech,
                           pairs=sum(map(len, subset.values())),
                           unlabelled_pairs=sum((a, t) not in labels
                                                for a, ts in subset.items() for t in ts),
                           kept_pairs=sum(map(len, strict.values())),
                           kept_techniques=len(strict))
                if strict:
                    rank = top(ranking(strict, n_tech))
                    # All labelled techniques stay in the denominator of Technique Coverage.
                    sp = make_problem(strict, techniques=subset)
                    row.update(
                        roles_recovered=len(ranking(strict, n_tech)),
                        top10_shared_full=len(set(rank) & set(top(RANKS[(base_year, var)]))),
                        top10_shared_same_techniques=len(set(rank) & set(sub_rank)),
                        top10=";".join(rank))
                    row.update(plan_columns("fixed", sp, budget, reference))
                    row["fixed_shared_same_techniques"] = len(
                        set(plan(sp, budget)[0]) & sub_plan)
                    row["same_techniques_all_pairs_plan"] = ids(sub_plan)
                    row.update(plan_columns("knee", sp, knee(sp), reference))
                rows.append(row)
    report("A. Only pairs both judges label RELEVANT", pd.DataFrame(rows), "A_strict_consensus",
           "`shared` compares with the plan of the paper for the same edition and variant; "
           "`same_techniques` compares with all retrieved pairs on the same labelled techniques, "
           "which separates the effect of the filter from the effect of using fewer techniques. "
           "Scope 2024 with `prompt 2, all labelled` covers the 48 techniques of the scenario.")

# --------------------------------------------------- B. prompt wording change
if "B" in PARTS:
    rows = [dict(judge="GPT-5.6 Sol", labels="screening", pairs=len(SCREENING),
                 **{x: SCREENING.count(x) for x in sorted(VALID)})]
    for judge, k in (("GPT", 0), ("Claude", 1)):
        extra = [v[k] for pair, v in PROMPT2_ALL.items() if pair not in set(PAIRS)]
        for name, labels in (("prompt 1, first pass", PASS1[judge]),
                             ("prompt 1, second pass", PASS2[judge]),
                             ("prompt 2, same pairs", PROMPT2[judge]),
                             ("prompt 2, 305 further pairs", extra)):
            rows.append(dict(judge=judge, labels=name, pairs=len(labels),
                             **{x: labels.count(x) for x in sorted(VALID)}))
    report("B. Label counts", pd.DataFrame(rows), "B_label_counts")

    def compare(what: str, first: list[str], second: list[str]) -> dict:
        return dict(comparison=what, kappa_3=round(kappa(first, second), 3),
                    kappa_strict=round(kappa(first, second, True), 3))

    rows = []
    for judge in ("GPT", "Claude"):
        rows += [compare(f"{judge}: prompt 1 first vs second pass", PASS1[judge], PASS2[judge]),
                 compare(f"{judge}: prompt 2 vs prompt 1 first pass", PROMPT2[judge], PASS1[judge]),
                 compare(f"{judge}: prompt 2 vs prompt 1 second pass", PROMPT2[judge], PASS2[judge]),
                 compare(f"GPT-5.6 Sol vs {judge}, prompt 1", SCREENING, PASS1[judge]),
                 compare(f"GPT-5.6 Sol vs {judge}, prompt 2", SCREENING, PROMPT2[judge])]
    rows += [compare("GPT vs Claude, prompt 1", PASS1["GPT"], PASS1["Claude"]),
             compare("GPT vs Claude, prompt 2", PROMPT2["GPT"], PROMPT2["Claude"])]
    report("B. Prompt change: agreement on the 1,048 pairs", pd.DataFrame(rows), "B_prompt_kappa")

    audit = read(AUDIT)
    index = {pair: i for i, pair in enumerate(PAIRS)}
    both = {name: ["RELEVANT" if g == c == "RELEVANT" else "OTHER"
                   for g, c in zip(labels["GPT"], labels["Claude"])]
            for name, labels in (("prompt 1", PASS1), ("prompt 2", PROMPT2))}
    rows = []
    for name, judge, labels in (("prompt 1", "GPT", PASS1["GPT"]),
                                ("prompt 1", "Claude", PASS1["Claude"]),
                                ("prompt 1", "both", both["prompt 1"]),
                                ("prompt 2", "GPT", PROMPT2["GPT"]),
                                ("prompt 2", "Claude", PROMPT2["Claude"]),
                                ("prompt 2", "both", both["prompt 2"])):
        for model in ("attack_bert", "minilm"):
            for v in "abc":
                hits = [labels[index[(r["attack_id"].strip(), r["nice_task_id"].strip())]]
                        == "RELEVANT" for r in audit if r[f"{model}_{v}_rank"]]
                rows.append(dict(prompt=name, judge=judge, model=model, variant=v.upper(),
                                 pairs=len(hits), p_at_10=round(sum(hits) / len(hits), 3)))
    report("B. Prompt change: P@10 (strict)", pd.DataFrame(rows), "B_prompt_p_at_10")


(OUTPUT / "second_revision_summary.md").write_text("\n".join(SUMMARY), encoding="utf-8")
print(f"\nResults written to {OUTPUT}")
