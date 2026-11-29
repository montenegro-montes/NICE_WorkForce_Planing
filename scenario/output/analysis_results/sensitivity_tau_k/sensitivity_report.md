# Sensitivity analysis of $\tau$ and $k$

This analysis covers the 24 requested ATTACK-BERT configurations (ENISA 2024/2025, variants A--C). It reuses the ranked similarity scores in the existing baseline mappings; no embedding model was executed. The six $\tau=0.25$, $k=10$ reconstructions matched the current paper artifacts for Tasks, candidate Work Roles, Top-10, Kneedle budget, selected Work Roles, actual staffing cost, and Hybrid Coverage.

## Findings

- **Does stricter filtering reduce Work Role saturation?** Yes, mainly when reducing $k$ from 10 to 5: saturation falls from 95.2%--100.0% at baseline to 90.5%--97.6%. Raising $\tau$ alone leaves saturation unchanged in five of six $k=10$ comparisons and reducing it by one role in the remaining $k=5$ comparison. Across non-baselines, saturation is 90.5%--100.0%.
- **Are the Top-10 stable?** Largely yes: non-baselines retain 8--10 of 10 baseline roles (Jaccard 0.667--1.000). The largest changes occur with $k=5$.
- **Do optimizer-selected Work Roles change substantially?** Changes are limited: Jaccard overlap is 0.750--1.000. Solutions are identical for 2025-A/B and all $k=10$ cases; $k=5$ changes one of seven roles in 2024 and one of nine in 2025-C. Exact membership is in `sensitivity_selected_roles.csv`.
- **How much do Kneedle budget and Hybrid Coverage vary?** Kneedle budgets do not change (maximum absolute change USD 0). Hybrid Coverage changes by -1.349 to +2.612 percentage points, with maximum absolute change 2.612 points. Positive deltas can occur because each filtered configuration has its own smaller denominator; they are not evidence of improved semantic mapping.
- **Do the paper's main conclusions remain valid?** The main structural results are robust within this limited grid: Kneedle budgets are invariant, Top-10 overlap remains high, and optimizer solutions are identical or differ by one role. Hybrid Coverage moves by at most 2.612 points. Top-10 membership remains comparatively stable under the tested $\tau/k$ choices. This is not semantic validation and does not test sensitivity to models, weights, costs, budgets, the greedy algorithm, or Kneedle settings.

## Method

For each ATT&CK technique, rows below $\tau$ were removed and only original ranks 1 through $k$ were retained. The existing ordering, tie treatment, eligible Tasks, ENISA/ATT&CK/NICE versions, variant weights, $\alpha=0.70$, initial workforce, average role costs, Hybrid Coverage, greedy implementation, budget grid, and Kneedle sensitivity $S=1.0$ were held fixed.
