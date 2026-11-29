#!/usr/bin/env python3
"""Recalculate the blinded judge metrics from archived evaluated pair labels."""

import csv
import os
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "scenario/output/analysis_results/attack_nice_embedding_variant_comparison/chatgpt 5.6"
SOURCE = BASE / "variant_comparison_candidates_evaluated.csv"
OUTPUT = Path(os.environ.get("REPRODUCE_OUTPUT_DIR", ROOT / "scenario/output")) / "analysis_results/reproduced_judge_metrics.csv"
METRICS = ("p_at_1", "p_at_3", "p_at_5", "p_at_10", "hit_at_5", "hit_at_10", "mrr_at_10")


def main() -> None:
    with SOURCE.open(encoding="utf-8-sig", newline="") as stream:
        pairs = list(csv.DictReader(stream))
    if len(pairs) != 1048:
        raise ValueError(f"Expected 1048 evaluated pairs; found {len(pairs)}")
    if any(p["codex_label"] not in {"RELEVANT", "UNCERTAIN", "NOT_RELEVANT"} for p in pairs):
        raise ValueError("Missing or unexpected judge label")

    case_ids = sorted({p["case_id"] for p in pairs})
    if len(case_ids) != 50:
        raise ValueError(f"Expected 50 techniques; found {len(case_ids)}")
    result = []
    for criterion, positives in (("strict", {"RELEVANT"}),
                                 ("inclusive", {"RELEVANT", "UNCERTAIN"})):
        for model, slug in (("ATTACK-BERT", "attack_bert"), ("MiniLM", "minilm")):
            for variant in "ABC":
                rank_key = f"{slug}_{variant.lower()}_rank"
                counts = {name: [] for name in METRICS}
                for case_id in case_ids:
                    ranked = sorted((p for p in pairs if p["case_id"] == case_id and p[rank_key]),
                                    key=lambda p: int(float(p[rank_key])))
                    if len(ranked) != 10 or [int(float(p[rank_key])) for p in ranked] != list(range(1, 11)):
                        raise ValueError(f"Incomplete Top-10 for {model} {variant} {case_id}")
                    flags = [p["codex_label"] in positives for p in ranked]
                    for k in (1, 3, 5, 10):
                        counts[f"p_at_{k}"].append(sum(flags[:k]) / k)
                    for k in (5, 10):
                        counts[f"hit_at_{k}"].append(float(any(flags[:k])))
                    first = next((i + 1 for i, flag in enumerate(flags) if flag), None)
                    counts["mrr_at_10"].append(1 / first if first else 0.0)
                row = {"embedding": model, "variant": variant, "criterion": criterion,
                       "techniques": len(case_ids)}
                row.update({name: sum(values) / len(values) for name, values in counts.items()})
                result.append(row)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(result[0]))
        writer.writeheader()
        writer.writerows(result)
    print(f"Recomputed {len(result)} judge metric rows from {len(pairs)} archived labels")


if __name__ == "__main__":
    main()
