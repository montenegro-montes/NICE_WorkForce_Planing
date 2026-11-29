# ATTACK-BERT versus MiniLM paired exploratory audit

## Design

The comparison keeps the same 50 techniques as the ATTACK-BERT exploratory audit. For each technique, it pools and deduplicates the precomputed variant A Top-10 from ATTACK-BERT and MiniLM (threshold 0.25), preferring 2025 mappings when a technique appears in both years. Model identity, ranks, and scores are removed before prelabelling; existing blinded labels are retained for previously audited pairs, and the same criteria are applied to MiniLM-only pairs. No embeddings or similarities were recomputed.

This is a **Codex-assisted exploratory comparison**, not expert validation. All `expert_label` and `expert_notes` fields remain empty.

## Preliminary metrics

| Model | P@1 | Hit@5 | MRR@10 | Mean relevant Tasks@10 |
|---|---:|---:|---:|---:|
| ATTACK-BERT | 0.2800 | 0.6600 | 0.4594 | 2.260 |
| MiniLM | 0.2600 | 0.6000 | 0.4006 | 1.860 |

The mean Top-10 Jaccard coefficient is 0.095 (range 0.000--0.429). Based on the reciprocal rank of the first prelabelled relevant Task, ATTACK-BERT wins 21 cases, MiniLM wins 17, and 12 are ties.

## Interpretation limits

P@1, Hit@5, and MRR@10 use Codex prelabels shared across models. Hit@5 indicates whether at least one relevant Task occurs in the first five; it is not Recall@5 because the complete set of relevant NICE Tasks is unknown. Differences describe sensitivity to the embedding ranking within this fixed sample and should not be interpreted as semantic validation until human review is completed.
