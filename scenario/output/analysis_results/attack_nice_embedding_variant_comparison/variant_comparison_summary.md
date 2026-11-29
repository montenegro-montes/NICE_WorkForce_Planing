# ATTACK-BERT versus MiniLM across variants A, B and C

## Design

The audit retains the current 50 techniques, including T1485, and pools the six precomputed Top-10 rankings: ATTACK-BERT A/B/C and MiniLM A/B/C at threshold 0.25. The union is deduplicated by technique--Task pair. Model, variant, rank, score, and retrieval source are hidden before prelabelling. The 920 existing shared labels are reused and the same criteria are applied to 128 newly introduced pairs. No embeddings or similarities were recomputed.

This is a Codex-assisted exploratory comparison, not expert validation. Expert fields remain empty.

## Preliminary metrics

| Model | Variant | P@1 | Hit@5 | MRR@10 | Mean relevant Tasks@10 |
|---|:---:|---:|---:|---:|---:|
| ATTACK-BERT | A | 0.2800 | 0.6600 | 0.4594 | 2.260 |
| ATTACK-BERT | B | 0.2800 | 0.6600 | 0.4455 | 2.180 |
| ATTACK-BERT | C | 0.2800 | 0.6200 | 0.4463 | 2.240 |
| MiniLM | A | 0.2600 | 0.6000 | 0.4006 | 1.860 |
| MiniLM | B | 0.2600 | 0.5000 | 0.3748 | 1.600 |
| MiniLM | C | 0.2600 | 0.5200 | 0.3744 | 1.640 |

## Ranking overlap

Mean within-model Top-10 Jaccard coefficients: ATTACK-BERT A--B: 0.901; ATTACK-BERT A--C: 0.859; ATTACK-BERT B--C: 0.883; MiniLM A--B: 0.818; MiniLM A--C: 0.803; MiniLM B--C: 0.838.

Mean ATTACK-BERT--MiniLM Top-10 Jaccard coefficients: variant A: 0.095; variant B: 0.080; variant C: 0.081.

Hit@5 is not Recall@5 because the complete relevant set across all NICE Tasks is unknown. All metrics use common Codex prelabels and require human validation before being described as expert results.
