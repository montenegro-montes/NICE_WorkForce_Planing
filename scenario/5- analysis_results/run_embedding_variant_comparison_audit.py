#!/usr/bin/env python3
"""Paired ATT&CK--NICE audit for ATTACK-BERT/MiniLM variants A, B and C."""

from __future__ import annotations

from importlib.util import module_from_spec, spec_from_file_location
from itertools import combinations
from pathlib import Path

import pandas as pd


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE = ROOT / "scenario/output/analysis_results/attack_nice_manual_audit"
LABEL_SOURCE = ROOT / "scenario/output/analysis_results/attack_nice_embedding_comparison"
MAPPINGS = ROOT / "scenario/output/all_models"
OUT = ROOT / "scenario/output/analysis_results/attack_nice_embedding_variant_comparison"
SEED = 42
MODELS = {"ATTACK-BERT": "attack_bert", "MiniLM": "minilm"}
VARIANTS = ("A", "B", "C")


def load_prelabel_function():
    source = HERE / "run_embedding_comparison_audit.py"
    if not source.exists():
        raise FileNotFoundError(source)
    spec = spec_from_file_location("embedding_comparison", source)
    module = module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module.prelabel


def ranking(model: str, token: str, variant: str, selected: set[str]) -> pd.DataFrame:
    frames = []
    for year in (2024, 2025):
        path = MAPPINGS / str(year) / "tasks" / f"scenario_tasks_{year}_{variant}_{token}.csv"
        if not path.exists():
            raise FileNotFoundError(path)
        frame = pd.read_csv(path, low_memory=False)
        frame = frame.loc[
            frame["scenario_id"].astype(str).str.upper().eq("RANSOMWARE")
            & frame["attack_id"].isin(selected)
            & pd.to_numeric(frame["selection_rank"], errors="coerce").le(10)
        ].copy()
        frame["source_year"] = year
        frames.append(frame)
    result = pd.concat(frames, ignore_index=True).sort_values(
        ["attack_id", "source_year", "selection_rank"],
        ascending=[True, False, True],
    ).drop_duplicates(["attack_id", "selection_rank"], keep="first")
    counts = result.groupby("attack_id")["selection_rank"].nunique()
    incomplete = sorted(selected - set(counts[counts.eq(10)].index))
    if incomplete:
        raise RuntimeError(
            f"{model} variant {variant} lacks a complete Top-10 for: "
            + ", ".join(incomplete)
        )
    slug = f"{token}_{variant.lower()}"
    return result.rename(columns={
        "task_id": "nice_task_id",
        "task_description": "nice_task_description",
        "selection_rank": f"{slug}_rank",
        "similarity_score": f"{slug}_score",
    })[[
        "attack_id", "nice_task_id", "nice_task_description",
        f"{slug}_rank", f"{slug}_score",
    ]]


def first_relevant(group: pd.DataFrame, rank_column: str) -> int | None:
    relevant = group.loc[
        group[rank_column].notna() & group["codex_label"].eq("RELEVANT"),
        rank_column,
    ]
    return int(relevant.min()) if not relevant.empty else None


def main() -> None:
    manual = SOURCE / "attack_nice_candidates.csv"
    existing_labels = LABEL_SOURCE / "embedding_comparison_prelabels.csv"
    for path in (manual, existing_labels):
        if not path.exists():
            raise FileNotFoundError(path)
    sample = pd.read_csv(manual, low_memory=False)
    if sample["attack_id"].nunique() != 50 or sample["attack_id"].eq("T1485").sum() != 10:
        raise RuntimeError("Expected the current 50-technique sample containing T1485")
    selected = set(sample["attack_id"])
    metadata_columns = [
        "case_id", "attack_id", "attack_name", "attack_description",
        "attack_tactics", "attack_platforms",
    ]
    metadata = sample[metadata_columns].drop_duplicates("attack_id")

    wide = None
    configurations = []
    for model, token in MODELS.items():
        for variant in VARIANTS:
            current = ranking(model, token, variant, selected)
            current = current.merge(
                metadata[["case_id", "attack_id"]],
                on="attack_id", how="left", validate="many_to_one",
            )
            configurations.append({
                "model": model,
                "variant": variant,
                "token": token,
                "slug": f"{token}_{variant.lower()}",
            })
            keys = ["case_id", "attack_id", "nice_task_id"]
            if wide is None:
                wide = current
            else:
                wide = wide.merge(
                    current, on=keys, how="outer",
                    suffixes=("", "_new"), validate="one_to_one",
                )
                if "nice_task_description_new" in wide:
                    wide["nice_task_description"] = wide[
                        "nice_task_description"
                    ].combine_first(wide["nice_task_description_new"])
                    wide = wide.drop(columns="nice_task_description_new")
    assert wide is not None
    wide = wide.merge(metadata, on=["case_id", "attack_id"], how="left", validate="many_to_one")
    rank_columns = [f"{c['slug']}_rank" for c in configurations]
    score_columns = [f"{c['slug']}_score" for c in configurations]
    wide["retrieved_by"] = wide.apply(
        lambda row: ";".join(
            f"{c['model']} {c['variant']}"
            for c in configurations if pd.notna(row[f"{c['slug']}_rank"])
        ), axis=1,
    )
    wide["expert_label"] = ""
    wide["expert_notes"] = ""

    identifiers = metadata_columns + ["nice_task_id", "nice_task_description"]
    blinded = wide[identifiers + ["expert_label", "expert_notes"]].sample(
        frac=1, random_state=SEED
    ).reset_index(drop=True)
    known = pd.read_csv(existing_labels, low_memory=False)[[
        "case_id", "attack_id", "nice_task_id", "codex_label",
        "codex_rationale", "codex_confidence", "needs_human_review",
    ]].drop_duplicates(["case_id", "attack_id", "nice_task_id"])
    labelled = blinded.merge(
        known, on=["case_id", "attack_id", "nice_task_id"],
        how="left", validate="one_to_one",
    )
    missing = labelled["codex_label"].isna()
    generated = labelled.loc[missing].apply(load_prelabel_function(), axis=1)
    generated.columns = [
        "codex_label", "codex_rationale", "codex_confidence",
        "needs_human_review",
    ]
    labelled.loc[missing, generated.columns] = generated.values
    lookup = wide[[
        "case_id", "attack_id", "nice_task_id", *rank_columns,
        *score_columns, "retrieved_by",
    ]]
    prelabels = labelled.merge(
        lookup, on=["case_id", "attack_id", "nice_task_id"],
        how="left", validate="one_to_one",
    )

    metric_rows = []
    case_rows = []
    for config in configurations:
        rank_column = f"{config['slug']}_rank"
        first_ranks = []
        relevant_counts = []
        for case_id, group in prelabels.groupby("case_id"):
            first = first_relevant(group, rank_column)
            relevant_count = int(
                (group[rank_column].notna() & group["codex_label"].eq("RELEVANT")).sum()
            )
            first_ranks.append(first)
            relevant_counts.append(relevant_count)
            case_rows.append({
                "case_id": case_id,
                "attack_id": group["attack_id"].iloc[0],
                "model": config["model"],
                "variant": config["variant"],
                "first_relevant_rank": first,
                "reciprocal_rank": 1 / first if first else 0,
                "relevant_tasks_at_10": relevant_count,
                "hit_at_1": first == 1,
                "hit_at_5": first is not None and first <= 5,
            })
        n = len(first_ranks)
        metric_rows.append({
            "model": config["model"],
            "variant": config["variant"],
            "n_cases": n,
            "p_at_1": sum(rank == 1 for rank in first_ranks) / n,
            "hit_at_5": sum(rank is not None and rank <= 5 for rank in first_ranks) / n,
            "mrr_at_10": sum(1 / rank if rank else 0 for rank in first_ranks) / n,
            "mean_relevant_at_10": sum(relevant_counts) / n,
        })
    metrics = pd.DataFrame(metric_rows)
    cases = pd.DataFrame(case_rows).sort_values(["case_id", "model", "variant"])

    pair_rows = []
    for left, right in combinations(configurations, 2):
        left_rank = f"{left['slug']}_rank"
        right_rank = f"{right['slug']}_rank"
        for case_id, group in prelabels.groupby("case_id"):
            left_ids = set(group.loc[group[left_rank].notna(), "nice_task_id"])
            right_ids = set(group.loc[group[right_rank].notna(), "nice_task_id"])
            pair_rows.append({
                "case_id": case_id,
                "attack_id": group["attack_id"].iloc[0],
                "left_model": left["model"], "left_variant": left["variant"],
                "right_model": right["model"], "right_variant": right["variant"],
                "shared_top10": len(left_ids & right_ids),
                "top10_jaccard": len(left_ids & right_ids) / len(left_ids | right_ids),
            })
    pairwise = pd.DataFrame(pair_rows)

    within = pairwise.loc[
        pairwise["left_model"].eq(pairwise["right_model"])
    ].groupby(
        ["left_model", "left_variant", "right_variant"], as_index=False
    ).agg(mean_jaccard=("top10_jaccard", "mean"),
          min_jaccard=("top10_jaccard", "min"),
          max_jaccard=("top10_jaccard", "max"))
    cross = pairwise.loc[
        pairwise["left_model"].ne(pairwise["right_model"])
        & pairwise["left_variant"].eq(pairwise["right_variant"])
    ].groupby("left_variant", as_index=False).agg(
        mean_jaccard=("top10_jaccard", "mean"),
        min_jaccard=("top10_jaccard", "min"),
        max_jaccard=("top10_jaccard", "max"),
    ).rename(columns={"left_variant": "variant"})

    metric_table = "\n".join(
        f"| {row.model} | {row.variant} | {row.p_at_1:.4f} | "
        f"{row.hit_at_5:.4f} | {row.mrr_at_10:.4f} | {row.mean_relevant_at_10:.3f} |"
        for row in metrics.itertuples()
    )
    within_text = "; ".join(
        f"{row.left_model} {row.left_variant}--{row.right_variant}: "
        f"{row.mean_jaccard:.3f}"
        for row in within.itertuples()
    )
    cross_text = "; ".join(
        f"variant {row.variant}: {row.mean_jaccard:.3f}"
        for row in cross.itertuples()
    )
    summary = f"""# ATTACK-BERT versus MiniLM across variants A, B and C

## Design

The audit retains the current 50 techniques, including T1485, and pools the six precomputed Top-10 rankings: ATTACK-BERT A/B/C and MiniLM A/B/C at threshold 0.25. The union is deduplicated by technique--Task pair. Model, variant, rank, score, and retrieval source are hidden before prelabelling. The {len(known)} existing shared labels are reused and the same criteria are applied to {int(missing.sum())} newly introduced pairs. No embeddings or similarities were recomputed.

This is a Codex-assisted exploratory comparison, not expert validation. Expert fields remain empty.

## Preliminary metrics

| Model | Variant | P@1 | Hit@5 | MRR@10 | Mean relevant Tasks@10 |
|---|:---:|---:|---:|---:|---:|
{metric_table}

## Ranking overlap

Mean within-model Top-10 Jaccard coefficients: {within_text}.

Mean ATTACK-BERT--MiniLM Top-10 Jaccard coefficients: {cross_text}.

Hit@5 is not Recall@5 because the complete relevant set across all NICE Tasks is unknown. All metrics use common Codex prelabels and require human validation before being described as expert results.
"""

    output_columns = identifiers + [
        *rank_columns, *score_columns, "retrieved_by", "codex_label",
        "codex_rationale", "codex_confidence", "needs_human_review",
        "expert_label", "expert_notes",
    ]
    candidates = wide.copy()
    for column in [
        "codex_label", "codex_rationale", "codex_confidence",
        "needs_human_review",
    ]:
        candidates[column] = ""
    OUT.mkdir(parents=True, exist_ok=True)
    candidates[output_columns].sort_values(
        ["case_id", "nice_task_id"]
    ).to_csv(OUT / "variant_comparison_candidates.csv", index=False)
    blinded.to_csv(OUT / "variant_comparison_blinded.csv", index=False)
    prelabels[output_columns].to_csv(
        OUT / "variant_comparison_prelabels.csv", index=False
    )
    metrics.to_csv(OUT / "variant_comparison_metrics.csv", index=False)
    cases.to_csv(OUT / "variant_comparison_cases.csv", index=False)
    pairwise.to_csv(OUT / "variant_comparison_pairwise_overlap.csv", index=False)
    within.to_csv(OUT / "variant_comparison_within_model_overlap.csv", index=False)
    cross.to_csv(OUT / "variant_comparison_cross_model_overlap.csv", index=False)
    (OUT / "variant_comparison_summary.md").write_text(summary, encoding="utf-8")
    print(
        f"Wrote {len(prelabels)} pooled pairs; reused {len(known)} labels and "
        f"prelabelled {int(missing.sum())} new pairs."
    )


if __name__ == "__main__":
    main()
