# Where each table of the paper comes from

The numbers are those of the second revision of the paper. Tables with an S are those of the
Supplementary Material.

`./reproduce.sh` has two stages. Stage 1 writes to `scenario/output/`. Its cost-independent results
are used in the paper. Its costs, budgets, and plans use `data/role_costs.csv`, the cost data of the
first versions of the paper, and are kept only for comparison. Stage 2 repeats every analysis that
depends on costs with the official data and writes to `official_costs_v2/results/`.

With `--output-dir DIR`, read `DIR/` instead of `scenario/output/` and `DIR/official_costs/` instead
of `official_costs_v2/results/`.

| Table | Content | File |
| --- | --- | --- |
| 5 | Tasks retrieved for T1485 | `scenario/output/latex_tables/t1485-top10.tex` |
| 6 | Work Role rankings | `scenario/output/latex_tables/top10_work_roles.tex` |
| 7 | Plans at the diminishing-returns point | `official_costs_v2/results/latex_tables/ransomware_budget_results.tex` |
| 8 | Precision of the embedding variants | `scenario/output/latex_tables/mapping_audit.tex` |
| 9 | Random-mapping baseline | `scenario/output/latex_tables/null_model.tex` |
| 10 | Alternative plans P1 to P4 | `official_costs_v2/results/revision2/analysis/A2_baselines.json`, `official_costs_v2/results/revision2.log` |
| 11 | Sensitivity to threshold and k | `official_costs_v2/results/latex_tables/sensitivity_tau_k.tex` |
| 12 | Sensitivity to the weights | `official_costs_v2/results/latex_tables/parameter_sensitivity.tex` |
| 13 | Cost uncertainty | `official_costs_v2/results/latex_tables/cost_uncertainty.tex` |
| S1, S2, S3 | Agreement, precision, and stability of the judges | `scenario/output/analysis_results/llm_judges/` |
| S4, S5, S6 | Second instructions: label counts, agreement, precision | `scenario/output/analysis_results/second_revision/B_*.csv` |
| S7 | Plan with the pairs accepted by both judges | `official_costs_v2/results/analysis_results/second_revision/A_strict_consensus.csv` |
| S8 | Judges of the role-first mapping | `scenario/output/latex_tables/bridge_judges.tex` |
| S11 | Occupations chosen or restricted by the authors | `official_costs_v2/sources/proxies.csv`, `restrict.csv` |

In `A2_baselines.json`, P1 is `size-only static, same budget`, P2 is `size-only marginal, same budget`,
P3 is `random (2024, 'A')`, and P4 is `CISA-derived team (9)`. The column "Shared with P4" of Table 10
compares the role lists of that file. For P3, it is the sum of the selection frequencies of the nine
roles of P4.

Tables 1 to 3, 14, S9, and S10 are not outputs of the scripts. Table 4 shows values displayed by the
application (`bash official_costs_v2/app.sh`).

Other results of the paper:

| Section | Content | File |
| --- | --- | --- |
| 6.1.2 | Second instructions and plan with the pairs accepted by both judges | See S4 to S7 |
| 6.2 | Role-first mapping: ranking overlap and random baseline | `scenario/output/analysis_results/llm_bridge_null.json` |
| 6.2 | Plans with the role-first mapping | `official_costs_v2/results/revision2.log`, `revision2/analysis/A2_baselines.json` |
| 6.4 | Roles excluded or with other costs, unadjusted overhead | `official_costs_v2/results/assumptions.csv` |
| 6.4 | Correlated costs | `official_costs_v2/results/revision2/analysis/A4_summary.csv` |
| 6.4 | More than one professional per role | `official_costs_v2/results/revision2/analysis/A3_*` |
| 6.5 | Greedy heuristic and exact optimizer | `official_costs_v2/results/batch_results_greedy/`, `batch_results_milp/` |
