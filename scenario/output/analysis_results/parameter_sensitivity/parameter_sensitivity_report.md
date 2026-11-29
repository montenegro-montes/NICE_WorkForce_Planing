# Parameter sensitivity analysis report

## Baseline validation

The configuration $\tau=0.25$, $k=10$, $\alpha=0.70$, $\lambda=0.60$ reproduced all six rows of Table 9 for Kneedle budget, workforce cost, number of additional roles, and Hybrid Coverage rounded to one decimal. It also reproduced the stored `role_score` at $\lambda=0.60$ to absolute tolerance $10^{-12}$.

## Inputs and implementation reused

- `threat_budget_coverage.py`: greedy optimizer, coverage functions, budget curve, and Kneedle implementation.
- `scenario/4-Analysis/work_role_breadth_analysis.py`: current workforce, budget grid, alpha baseline, average-cost scenario, and Kneedle sensitivity.
- `scenario/2-MapThreat/map_to_roles.py`: role-score definition.
- Existing ATTACK-BERT task mappings and role detail/summary CSVs.
- `data/role_costs.csv`: unchanged average Work Role costs.

No embeddings or similarities were recomputed.

## Changes

Production scripts modified: none. The analysis only writes the CSV results and Markdown report in this output directory.
