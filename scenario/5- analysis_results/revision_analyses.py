"""Supplementary analyses for the COSE-D-26-05608 revision.

1. Reproduce the baseline knee results (greedy, Hybrid Coverage).
2. Cost uncertainty: min/max scenarios, excluding estimated costs, and Monte Carlo
   sampling of per-role costs from triangular(min, avg, max).
3. Saturation null model for the Task-to-Work-Role projection.
"""
import argparse
import sys, json, random, copy, statistics as st
from pathlib import Path
import numpy as np
import pandas as pd

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[2])
parser.add_argument("--output-dir", type=Path, default=None)
parser.add_argument("--monte-carlo-draws", type=int, default=200)
parser.add_argument("--null-draws", type=int, default=1000)
args = parser.parse_args()
if args.monte_carlo_draws < 1 or args.null_draws < 1:
    parser.error("draw counts must be positive")
REPO = args.repo_root.resolve()
OUTPUT = (args.output_dir or REPO / "scenario/output/analysis_results/revision_analyses").resolve()
OUTPUT.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(REPO / "web-force"))
import threat_budget_coverage as T  # noqa
import frameworkNice as F  # noqa

DATA = REPO / "scenario/data"
MAPPINGS = REPO / "scenario/output/all_models"
INIT = ["DD-WRL-004", "DD-WRL-006"]
GRID = [x * 1e5 for x in range(1, 11)] + [1e6 + 2.5e5 * i for i in range(1, 17)]
OUT = {}


def files(year, var):
    base = MAPPINGS / str(year)
    return (base / "tasks" / f"scenario_tasks_{year}_{var}_attack_bert.csv",
            base / "roles" / f"enisa_roles_{year}_{var}_attack_bert_details.csv",
            DATA / "role_costs.csv")


def problem(year, var, cost="avg", excl=False):
    s, tr, rc = T.load_inputs(*files(year, var))
    return T.prepare_problem(s, tr, rc, "RANSOMWARE", cost_scenario=cost,
                             exclude_estimated_costs=excl)


def init_cost(prob):
    return sum(prob["role_cost"][r] for r in INIT)


def greedy_total(prob, total):
    return T.optimize_greedy(prob, max(0.0, total - init_cost(prob)), "hybrid", INIT, 0.7)


def knee(prob):
    ic = init_cost(prob)
    totals = sorted({ic, *[b for b in GRID if b >= ic]})
    curve = T.budget_curve(prob, [t - ic for t in totals], algorithm="greedy",
                           coverage_mode="hybrid", current_roles=INIT, task_alpha=0.7)
    curve["budget"] = curve["budget"] + ic
    k = T.kneedle_saturation_point(curve, "hybrid_coverage_pct")
    if k is None:
        return None
    res = greedy_total(prob, k["budget"])
    return dict(budget=k["budget"], hc=k["coverage"],
                res=res)


def sel(res):
    return {d["role_id"] for d in res.selected_roles} - set(INIT)


# ---------- 1-2. baseline and cost uncertainty ----------
rows = []
mc_rows = []
freq = {}
rng = np.random.default_rng(20261124)
N_MC = args.monte_carlo_draws
for year in (2024, 2025):
    for var in "ABC":
        base_p = problem(year, var)
        b = knee(base_p)
        base_sel = sel(b["res"])
        row = dict(year=year, var=var, base_knee=b["budget"], base_hc=b["hc"],
                   base_n=len(base_sel))
        for sc in ("min", "max"):
            kk = knee(problem(year, var, sc))
            row[f"{sc}_knee"] = kk["budget"]; row[f"{sc}_hc"] = kk["hc"]
            row[f"{sc}_n"] = len(sel(kk["res"]))
            row[f"{sc}_jacc"] = len(sel(kk["res"]) & base_sel) / len(sel(kk["res"]) | base_sel)
        try:
            kk = knee(problem(year, var, "avg", excl=True))
            row["excl_knee"] = kk["budget"]; row["excl_hc"] = kk["hc"]; row["excl_n"] = len(sel(kk["res"]))
        except Exception as e:  # noqa
            row["excl_err"] = str(e)
        rows.append(row)

        # Monte Carlo triangular costs
        rc = pd.read_csv(DATA / "role_costs.csv").set_index("role_id")
        cfg = f"{year}-{var}"
        freq[cfg] = {}
        for it in range(N_MC):
            p = copy.deepcopy(base_p)
            for r in p["role_cost"]:
                lo, mo, hi = rc.loc[r, ["cost_min", "cost_avg", "cost_max"]]
                p["role_cost"][r] = float(rng.triangular(lo, mo, hi))
            # fixed baseline knee budget
            res_fixed = greedy_total(p, b["budget"])
            s_fixed = sel(res_fixed)
            kk = knee(p)
            s_k = sel(kk["res"]) if kk else set()
            for r in s_k:
                freq[cfg][r] = freq[cfg].get(r, 0) + 1
            mc_rows.append(dict(cfg=cfg, knee=kk["budget"] if kk else np.nan,
                                hc=kk["hc"] if kk else np.nan, n=len(s_k),
                                jacc_fixed=len(s_fixed & base_sel) / len(s_fixed | base_sel),
                                hc_fixed=res_fixed.final_hybrid_coverage_pct if hasattr(res_fixed, "final_hybrid_coverage_pct") else np.nan))
        freq[cfg] = {r: c / N_MC for r, c in sorted(freq[cfg].items(), key=lambda x: -x[1])}
        freq[cfg]["__base__"] = sorted(base_sel)

det = pd.DataFrame(rows)
mc = pd.DataFrame(mc_rows)
det.to_csv(OUTPUT / "cost_deterministic.csv", index=False)
mc.to_csv(OUTPUT / "cost_montecarlo_raw.csv", index=False)
print(det.to_string())
summ = mc.groupby("cfg").agg(
    knee_med=("knee", "median"), knee_p5=("knee", lambda x: x.quantile(.05)),
    knee_p95=("knee", lambda x: x.quantile(.95)),
    n_med=("n", "median"), n_min=("n", "min"), n_max=("n", "max"),
    hc_p5=("hc", lambda x: x.quantile(.05)), hc_p95=("hc", lambda x: x.quantile(.95)),
    jacc_mean=("jacc_fixed", "mean"), jacc_p5=("jacc_fixed", lambda x: x.quantile(.05)),
    hcfix_p5=("hc_fixed", lambda x: x.quantile(.05)), hcfix_p95=("hc_fixed", lambda x: x.quantile(.95)))
summ.to_csv(OUTPUT / "cost_montecarlo_summary.csv")
print(summ.to_string())
with (OUTPUT / "cost_mc_selection_freq.json").open("w", encoding="utf-8") as handle:
    json.dump(freq, handle, indent=1)

# ---------- 3. saturation null model ----------
j = json.load(open(DATA / "v2-2-0_nf_components.json"))
nodes = F.build_node_index(j["elements"]); adj = F.build_adjacency(F.build_edges(j, nodes))
roles = [e["element_identifier"] for e in j["elements"] if e["element_type"] == "work_role"]
role_tasks = {r: F.role_coverage(r, adj, nodes)["tasks"] for r in roles}
task_roles = {}
for r, ts in role_tasks.items():
    for t in ts:
        task_roles.setdefault(t, set()).add(r)
universe = sorted(task_roles)
print("roles", len(roles), "task universe with >=1 role", len(universe))


def role_scores(mapping, n_tech, lam=0.6):
    """mapping: dict technique -> list[(task, score)]"""
    ev = {}
    for a, lst in mapping.items():
        best = {}
        for t, s in lst:
            for r in task_roles.get(t, ()):
                best[r] = max(best.get(r, 0), s)
        for r, s in best.items():
            ev.setdefault(r, []).append(s)
    sc = {r: lam * len(v) / n_tech + (1 - lam) * sum(v) / n_tech for r, v in ev.items()}
    return sc


def top10(sc):
    return [r for r, _ in sorted(sc.items(), key=lambda x: -x[1])[:10]]


obs = {}
for year in (2024, 2025):
    for var in "ABC":
        df = pd.read_csv(files(year, var)[0])
        df = df[df.scenario_id == "RANSOMWARE"]
        m = {a: list(zip(g.task_id, g.similarity_score)) for a, g in df.groupby("attack_id")}
        obs[(year, var)] = m

null_rows = []
R = args.null_draws
rr = random.Random(7)
for var in "ABC":
    o24, o25 = obs[(2024, var)], obs[(2025, var)]
    s24, s25 = role_scores(o24, len(o24)), role_scores(o25, len(o25))
    obs_overlap = len(set(top10(s24)) & set(top10(s25)))
    obs_roles = (len(s24), len(s25))
    nt24 = len({t for l in o24.values() for t, _ in l})
    ov, nroles, ov_obs24, nroles_size, ov5 = [], [], [], [], []
    obs5 = len(set(top10(s24)[:5]) & set(top10(s25)[:5]))
    for _ in range(R):
        def rand_map(o):
            return {a: list(zip(rr.sample(universe, len(l)), [s for _, s in l])) for a, l in o.items()}
        r24, r25 = rand_map(o24), rand_map(o25)
        t24, t25 = top10(role_scores(r24, len(o24))), top10(role_scores(r25, len(o25)))
        ov.append(len(set(t24) & set(t25)))
        ov5.append(len(set(t24[:5]) & set(t25[:5])))
        ov_obs24.append(len(set(t24) & set(top10(s24))))
        nroles.append(len(role_scores(r24, len(o24))))
        rand_set = rr.sample(universe, nt24)
        nroles_size.append(len({r for t in rand_set for r in task_roles[t]}))
    null_rows.append(dict(variant=var, obs_roles_2024=obs_roles[0], obs_roles_2025=obs_roles[1],
                          obs_top10_overlap=obs_overlap,
                          null_roles_mean=np.mean(nroles), null_roles_p5=np.percentile(nroles, 5),
                          randset_roles_mean=np.mean(nroles_size), randset_roles_min=min(nroles_size),
                          null_overlap_mean=np.mean(ov), null_overlap_p95=np.percentile(ov, 95),
                          p_null_overlap_ge_obs=np.mean(np.array(ov) >= obs_overlap),
                          null_vs_obs2024_top10_mean=np.mean(ov_obs24),
                          obs_top5_overlap=obs5, null_top5_mean=np.mean(ov5),
                          p_null_top5_ge_obs=np.mean(np.array(ov5) >= obs5),
                          n_tasks_2024=nt24))
null = pd.DataFrame(null_rows)
null.to_csv(OUTPUT / "saturation_null.csv", index=False)
print(null.to_string())

# role size ranking (number of NICE tasks) vs observed top-10
size_top10 = [r for r, _ in sorted(role_tasks.items(), key=lambda x: -len(x[1]))[:10]]
print("size top10", size_top10)
for var in "ABC":
    for y in (2024, 2025):
        t = top10(role_scores(obs[(y, var)], len(obs[(y, var)])))
        print(y, var, t, "overlap with size-top10:", len(set(t) & set(size_top10)))
