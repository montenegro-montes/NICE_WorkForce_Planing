#!/usr/bin/env python3
"""Paired ATTACK-BERT vs MiniLM exploratory ATT&CK--NICE audit."""

from __future__ import annotations

import re
from pathlib import Path

import pandas as pd


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE = ROOT / "scenario/output/analysis_results/attack_nice_manual_audit"
MAPPINGS = ROOT / "scenario/output/all_models"
OUT = ROOT / "scenario/output/analysis_results/attack_nice_embedding_comparison"
SEED = 42


def normalize(value: object) -> str:
    return re.sub(r"[^a-z0-9 ]+", " ", str(value).lower()).strip()


def prelabel(row: pd.Series) -> pd.Series:
    attack = normalize(" ".join([
        row["attack_name"], row["attack_description"],
        row["attack_tactics"], row["attack_platforms"],
    ]))
    task = normalize(row["nice_task_description"])
    tactic = str(row["attack_tactics"]).split(";")[0].strip().lower()
    concepts = {
        "credential": ["credential", "password", "authentication", "account", "identity", "token", "privilege"],
        "network": ["network", "traffic", "firewall", "protocol", "packet", "communication", "remote", "connection"],
        "malware": ["malware", "malicious", "code", "software", "binary", "executable", "reverse engineering"],
        "forensics": ["forensic", "evidence", "incident", "investigat", "artifact", "log", "analysis"],
        "data": ["data", "file", "information", "storage", "backup", "recovery", "encrypt", "exfiltrat"],
        "system": ["system", "host", "endpoint", "operating", "registry", "process", "service", "configuration"],
        "vulnerability": ["vulnerab", "exploit", "penetration", "patch", "weakness", "assessment"],
        "monitoring": ["detect", "monitor", "alert", "indicator", "event", "anomal", "threat"],
        "access": ["access", "permission", "authorization", "account", "privilege", "identity"],
        "response": ["respond", "contain", "eradicate", "recover", "remediat", "incident"],
    }
    hits = [
        name for name, words in concepts.items()
        if any(word in attack for word in words)
        and any(word in task for word in words)
    ]
    direct = any(
        any(word in attack for word in attack_words)
        and any(word in task for word in task_words)
        for attack_words, task_words in [
            (["registry"], ["registry", "configuration"]),
            (["powershell", "command shell", "script"], ["script", "command", "powershell"]),
            (["credential", "password"], ["credential", "password", "authentication"]),
            (["network", "protocol", "proxy"], ["network", "traffic", "protocol"]),
            (["file", "directory", "data"], ["file", "data", "storage"]),
            (["process"], ["process", "malware"]),
            (["account"], ["account", "identity"]),
            (["service"], ["service", "system"]),
            (["vulnerability", "exploit"], ["vulnerab", "exploit", "penetration"]),
            (["phishing"], ["phishing", "social engineering", "email"]),
            (["recovery", "backup"], ["recovery", "backup"]),
        ]
    )
    operational = any(word in task for word in [
        "detect", "monitor", "analy", "investigat", "respond", "incident",
        "forensic", "vulnerab", "secure", "protect", "configure", "administer",
        "test", "recover", "remediat",
    ])
    governance = any(word in task for word in [
        "policy", "governance", "workforce", "training", "education",
        "compliance", "strategy", "budget", "legal",
    ])
    lexical = {
        word for word in attack.split() if len(word) > 5
    } & {
        word for word in task.split() if len(word) > 5
    }
    if direct and operational:
        label = "RELEVANT"
        confidence = "HIGH" if len(hits) >= 2 else "MEDIUM"
        rationale = (
            "Conexión operativa directa: la Task aborda "
            f"{', '.join(hits[:3]) or 'un componente explícito'}, relevante para "
            "la técnica o para su detección o mitigación."
        )
    elif len(hits) >= 2 and operational:
        label, confidence = "RELEVANT", "MEDIUM"
        rationale = (
            f"La Task contribuye operacionalmente mediante {', '.join(hits[:3])}; "
            "la relación es defendible aunque no reproduzca la acción adversaria."
        )
    elif governance and (hits or tactic in {"initial access", "impact"}):
        label, confidence = "UNCERTAIN", "LOW"
        rationale = (
            "La relación es indirecta y principalmente de gobierno, política o "
            "capacitación; su utilidad depende del contexto organizativo."
        )
    elif operational and len(hits) == 1:
        label, confidence = "UNCERTAIN", "MEDIUM"
        rationale = (
            f"Existe una conexión operacional posible mediante {hits[0]}, pero la "
            "descripción no demuestra que sea específica para esta técnica."
        )
    else:
        label = "NOT_RELEVANT"
        confidence = "HIGH" if not lexical else "MEDIUM"
        rationale = (
            "No se observa una conexión operacional específica y defendible; la "
            "coincidencia es general o principalmente léxica."
        )
    review = bool(
        label == "UNCERTAIN" or confidence == "LOW" or governance
        or (lexical and not direct)
    )
    return pd.Series([label, rationale, confidence, review])


def load_minilm(selected: pd.DataFrame) -> pd.DataFrame:
    frames = []
    technique_ids = set(selected["attack_id"])
    for year in (2024, 2025):
        path = MAPPINGS / str(year) / "tasks" / f"scenario_tasks_{year}_A_minilm.csv"
        if not path.exists():
            raise FileNotFoundError(path)
        frame = pd.read_csv(path, low_memory=False)
        frame = frame.loc[
            frame["scenario_id"].astype(str).str.upper().eq("RANSOMWARE")
            & frame["attack_id"].isin(technique_ids)
            & pd.to_numeric(frame["selection_rank"], errors="coerce").le(10)
        ].copy()
        frame["source_year"] = year
        frames.append(frame)
    combined = pd.concat(frames, ignore_index=True)
    combined = combined.sort_values(
        ["attack_id", "source_year", "selection_rank"],
        ascending=[True, False, True],
    ).drop_duplicates(["attack_id", "selection_rank"], keep="first")
    counts = combined.groupby("attack_id")["selection_rank"].nunique()
    missing = sorted(technique_ids - set(counts[counts.eq(10)].index))
    if missing:
        raise RuntimeError(
            "MiniLM does not contain ten stored candidates for: " + ", ".join(missing)
        )
    return combined


def model_metrics(prelabels: pd.DataFrame, model: str, rank_column: str) -> dict:
    rows = prelabels.loc[prelabels[rank_column].notna()].copy()
    rows[rank_column] = rows[rank_column].astype(int)
    first_relevant = []
    relevant_at_10 = []
    for _, group in rows.groupby("case_id"):
        relevant = group.loc[group["codex_label"].eq("RELEVANT")]
        ranks = relevant[rank_column].tolist()
        first_relevant.append(min(ranks) if ranks else None)
        relevant_at_10.append(len(ranks))
    n = len(first_relevant)
    return {
        "model": model,
        "n_cases": n,
        "p_at_1": sum(rank == 1 for rank in first_relevant) / n,
        "hit_at_5": sum(rank is not None and rank <= 5 for rank in first_relevant) / n,
        "mrr_at_10": sum(1 / rank if rank else 0 for rank in first_relevant) / n,
        "mean_relevant_at_10": sum(relevant_at_10) / n,
    }


def main() -> None:
    candidates_path = SOURCE / "attack_nice_candidates.csv"
    prelabels_path = SOURCE / "attack_nice_codex_prelabels.csv"
    for path in (candidates_path, prelabels_path):
        if not path.exists():
            raise FileNotFoundError(path)
    attack = pd.read_csv(candidates_path, low_memory=False)
    old_labels = pd.read_csv(prelabels_path, low_memory=False)
    if attack["attack_id"].nunique() != 50:
        raise RuntimeError("The source audit does not contain exactly 50 techniques")

    metadata_columns = [
        "case_id", "attack_id", "attack_name", "attack_description",
        "attack_tactics", "attack_platforms",
    ]
    metadata = attack[metadata_columns].drop_duplicates("attack_id")
    attack_ranked = attack.rename(columns={
        "attack_bert_rank": "attack_bert_rank",
        "attack_bert_score": "attack_bert_score",
    })[["case_id", "attack_id", "nice_task_id", "nice_task_description",
        "attack_bert_rank", "attack_bert_score"]]

    minilm_raw = load_minilm(attack)
    minilm = minilm_raw.merge(
        metadata[["case_id", "attack_id"]], on="attack_id", how="left",
        validate="many_to_one",
    ).rename(columns={
        "task_id": "nice_task_id",
        "task_description": "nice_task_description",
        "selection_rank": "minilm_rank",
        "similarity_score": "minilm_score",
    })[["case_id", "attack_id", "nice_task_id", "nice_task_description",
        "minilm_rank", "minilm_score"]]

    pooled = attack_ranked.merge(
        minilm,
        on=["case_id", "attack_id", "nice_task_id"],
        how="outer",
        suffixes=("_attack", "_minilm"),
        validate="one_to_one",
    )
    pooled["nice_task_description"] = pooled[
        "nice_task_description_attack"
    ].combine_first(pooled["nice_task_description_minilm"])
    pooled = pooled.drop(columns=[
        "nice_task_description_attack", "nice_task_description_minilm"
    ]).merge(metadata, on=["case_id", "attack_id"], how="left", validate="many_to_one")
    pooled["retrieved_by"] = "both"
    pooled.loc[pooled["minilm_rank"].isna(), "retrieved_by"] = "ATTACK-BERT only"
    pooled.loc[pooled["attack_bert_rank"].isna(), "retrieved_by"] = "MiniLM only"
    pooled["expert_label"] = ""
    pooled["expert_notes"] = ""

    identifier_columns = [
        "case_id", "attack_id", "attack_name", "attack_description",
        "attack_tactics", "attack_platforms", "nice_task_id",
        "nice_task_description",
    ]
    blinded = pooled[identifier_columns + ["expert_label", "expert_notes"]].sample(
        frac=1, random_state=SEED
    ).reset_index(drop=True)

    known = old_labels[[
        "case_id", "attack_id", "nice_task_id", "codex_label",
        "codex_rationale", "codex_confidence", "needs_human_review",
    ]].drop_duplicates(["case_id", "attack_id", "nice_task_id"])
    labelled = blinded.merge(
        known, on=["case_id", "attack_id", "nice_task_id"], how="left",
        validate="one_to_one",
    )
    missing = labelled["codex_label"].isna()
    generated = labelled.loc[missing].apply(prelabel, axis=1)
    generated.columns = [
        "codex_label", "codex_rationale", "codex_confidence",
        "needs_human_review",
    ]
    labelled.loc[missing, generated.columns] = generated.values

    rank_columns = pooled[[
        "case_id", "attack_id", "nice_task_id", "attack_bert_rank",
        "attack_bert_score", "minilm_rank", "minilm_score", "retrieved_by",
    ]]
    prelabels = labelled.merge(
        rank_columns, on=["case_id", "attack_id", "nice_task_id"], how="left",
        validate="one_to_one",
    )

    attack_metrics = model_metrics(prelabels, "ATTACK-BERT", "attack_bert_rank")
    minilm_metrics = model_metrics(prelabels, "MiniLM", "minilm_rank")
    metrics = pd.DataFrame([attack_metrics, minilm_metrics])

    case_rows = []
    for case_id, group in prelabels.groupby("case_id"):
        aid = group["attack_id"].iloc[0]
        attack_top = set(group.loc[group["attack_bert_rank"].notna(), "nice_task_id"])
        mini_top = set(group.loc[group["minilm_rank"].notna(), "nice_task_id"])
        first = {}
        for model, rank_col in [
            ("ATTACK-BERT", "attack_bert_rank"), ("MiniLM", "minilm_rank")
        ]:
            relevant = group.loc[
                group[rank_col].notna() & group["codex_label"].eq("RELEVANT"),
                rank_col,
            ]
            first[model] = int(relevant.min()) if not relevant.empty else None
        attack_rr = 1 / first["ATTACK-BERT"] if first["ATTACK-BERT"] else 0
        mini_rr = 1 / first["MiniLM"] if first["MiniLM"] else 0
        winner = "tie"
        if attack_rr > mini_rr:
            winner = "ATTACK-BERT"
        elif mini_rr > attack_rr:
            winner = "MiniLM"
        case_rows.append({
            "case_id": case_id,
            "attack_id": aid,
            "top10_shared_count": len(attack_top & mini_top),
            "top10_jaccard": len(attack_top & mini_top) / len(attack_top | mini_top),
            "attack_bert_first_relevant_rank": first["ATTACK-BERT"],
            "minilm_first_relevant_rank": first["MiniLM"],
            "reciprocal_rank_winner": winner,
        })
    cases = pd.DataFrame(case_rows).sort_values("case_id")
    winners = cases["reciprocal_rank_winner"].value_counts()

    output_columns = identifier_columns + [
        "attack_bert_rank", "attack_bert_score", "minilm_rank", "minilm_score",
        "retrieved_by", "codex_label", "codex_rationale", "codex_confidence",
        "needs_human_review", "expert_label", "expert_notes",
    ]
    candidates = pooled.copy()
    for column in ["codex_label", "codex_rationale", "codex_confidence",
                   "needs_human_review"]:
        candidates[column] = ""

    summary = f"""# ATTACK-BERT versus MiniLM paired exploratory audit

## Design

The comparison keeps the same 50 techniques as the ATTACK-BERT exploratory audit. For each technique, it pools and deduplicates the precomputed variant A Top-10 from ATTACK-BERT and MiniLM (threshold 0.25), preferring 2025 mappings when a technique appears in both years. Model identity, ranks, and scores are removed before prelabelling; existing blinded labels are retained for previously audited pairs, and the same criteria are applied to MiniLM-only pairs. No embeddings or similarities were recomputed.

This is a **Codex-assisted exploratory comparison**, not expert validation. All `expert_label` and `expert_notes` fields remain empty.

## Preliminary metrics

| Model | P@1 | Hit@5 | MRR@10 | Mean relevant Tasks@10 |
|---|---:|---:|---:|---:|
| ATTACK-BERT | {attack_metrics['p_at_1']:.4f} | {attack_metrics['hit_at_5']:.4f} | {attack_metrics['mrr_at_10']:.4f} | {attack_metrics['mean_relevant_at_10']:.3f} |
| MiniLM | {minilm_metrics['p_at_1']:.4f} | {minilm_metrics['hit_at_5']:.4f} | {minilm_metrics['mrr_at_10']:.4f} | {minilm_metrics['mean_relevant_at_10']:.3f} |

The mean Top-10 Jaccard coefficient is {cases['top10_jaccard'].mean():.3f} (range {cases['top10_jaccard'].min():.3f}--{cases['top10_jaccard'].max():.3f}). Based on the reciprocal rank of the first prelabelled relevant Task, ATTACK-BERT wins {int(winners.get('ATTACK-BERT', 0))} cases, MiniLM wins {int(winners.get('MiniLM', 0))}, and {int(winners.get('tie', 0))} are ties.

## Interpretation limits

P@1, Hit@5, and MRR@10 use Codex prelabels shared across models. Hit@5 indicates whether at least one relevant Task occurs in the first five; it is not Recall@5 because the complete set of relevant NICE Tasks is unknown. Differences describe sensitivity to the embedding ranking within this fixed sample and should not be interpreted as semantic validation until human review is completed.
"""

    OUT.mkdir(parents=True, exist_ok=True)
    candidates[output_columns].sort_values(
        ["case_id", "attack_id", "nice_task_id"]
    ).to_csv(OUT / "embedding_comparison_candidates.csv", index=False)
    blinded.to_csv(OUT / "embedding_comparison_blinded.csv", index=False)
    prelabels[output_columns].to_csv(
        OUT / "embedding_comparison_prelabels.csv", index=False
    )
    metrics.to_csv(OUT / "embedding_comparison_metrics.csv", index=False)
    cases.to_csv(OUT / "embedding_comparison_cases.csv", index=False)
    (OUT / "embedding_comparison_summary.md").write_text(summary, encoding="utf-8")
    print(
        f"Wrote {len(prelabels)} pooled pairs for 50 techniques; "
        f"{missing.sum()} new pairs prelabelled."
    )


if __name__ == "__main__":
    main()
