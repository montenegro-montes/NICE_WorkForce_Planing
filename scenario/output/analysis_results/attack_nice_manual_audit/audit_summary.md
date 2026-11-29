# ATT&CK--NICE manual-audit summary

## Scope and provenance

This deliverable is a **Codex-assisted exploratory audit**, not the missing historical benchmark. It contains 50 techniques and 500 technique--Task pairs. No human labels were recovered. `expert_label` and `expert_notes` are intentionally empty.

For reproducibility, the 50 techniques were sampled proportionally by their first official ATT&CK tactic from the 106 ransomware techniques in the combined 2024--2025 scenarios that had ten stored candidates, using NumPy seed 42 and mandatory inclusion of T1485; their Top-10 Tasks were taken from the precomputed ATTACK-BERT variant A ranking (`technique_weight=1.0`, `tactic_weight=0.0`, `mitigation_weight=0.0`, threshold 0.25), preferring the 2025 row when a technique appeared in both years.

## Blinding and prelabelling

`attack_nice_blinded.csv` removes rank and score and shuffles rows with seed 42. Codex prelabels were produced from the technique description, official tactics/platforms and NICE Task description only; ATTACK-BERT scores were restored afterward. Counts: RELEVANT=113, NOT_RELEVANT=358, UNCERTAIN=29; 120 of 500 pairs are flagged for human review.

## Preliminary metrics

- P@1: 0.2800
- Hit@5: 0.6600
- MRR@10: 0.4594

These are exploratory metrics derived from Codex prelabels, not expert-validation results and not reproductions of 0.64/0.94/0.7681.

**Hit@5 versus Recall@5:** Hit@5 asks whether at least one relevant Task appears in the first five results for each technique. Recall@5 divides the number of relevant Tasks retrieved in the first five by the complete number of relevant Tasks for that technique. Because this audit labels only the displayed top 10 and does not establish the complete relevant set across all NICE Tasks, Recall@5 is not calculable and the term is not used.

## Human review status

All 500 Codex prelabels remain subject to expert review. Rows marked `needs_human_review=true` deserve priority, especially UNCERTAIN, indirect, governance/policy, low-confidence, or potentially lexical matches. Human reviewers should enter only `expert_label` and `expert_notes` in the workbook.

## Workbook generation status

The requested `attack_nice_human_review.xlsx` could not be authored in this session because the mandatory `@oai/artifact-tool` dependency loader is unavailable. The spreadsheet workflow explicitly prohibits substituting `openpyxl`, `xlsxwriter`, or another authoring library. The CSV review data are complete, but the formatted workbook remains pending.
