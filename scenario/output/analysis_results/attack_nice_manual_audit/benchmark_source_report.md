# Benchmark source report

## Status

The original benchmark could not be located. Exact searches for `benchmark`, `gold`, `ground_truth`, `manual_labels`, `expert_labels`, `P@1`, `R@5`, `Recall@5`, `MRR`, and the literal value `0.7681` found no benchmark cases, human relevance labels, metric definitions, or evaluation script. Therefore the reported ATTACK-BERT values P@1=0.64, R@5=0.94, and MRR=0.7681 cannot be reproduced or their provenance verified from the available project.

No labels were constructed retrospectively to match those values.

## Exploratory replacement

Name: **Codex-assisted exploratory audit**.

- Source population: 114 unique ATT&CK techniques present in the union of ransomware scenarios for ENISA 2024 and 2025. The sampling frame was restricted to the 106 techniques having ten precomputed candidates above the original threshold; techniques with fewer than ten stored candidates were not supplemented or recomputed.
- Sample: 50 unique techniques, stratified proportionally by the first official ATT&CK tactic listed in `mitre_tactic_names`, with representation safeguards, NumPy random generator seed 42, and explicit inclusion of T1485.
- Rankings: existing ATTACK-BERT variant A mappings (`technique_weight=1.0`, `tactic_weight=0.0`, `mitigation_weight=0.0`), top 10, threshold 0.25; 2025 rows preferred when a technique occurs in both years.
- Candidate universe: official NICE Tasks in NIST NICE Framework Components v2.2.0 used by the existing mapping pipeline.
- Labels: Codex-generated prelabels, not expert validation.

The original 50 cases, original relevant Tasks, manual-label status, exact historical metric definitions, candidate list, semantic variant, and producing script remain unknown.
