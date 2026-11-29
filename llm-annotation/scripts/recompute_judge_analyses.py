#!/usr/bin/env python3
"""Recompute paper judge comparisons from archived, already blinded labels."""

from __future__ import annotations

import csv
import os
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
JUDGES = ROOT / "llm-annotation/05_judges"
EMBEDDING = JUDGES / "judge_1048_pairs_embedding"
BRIDGE = JUDGES / "judge_42roles"
OUT = Path(os.environ.get("REPRODUCE_OUTPUT_DIR", ROOT / "scenario/output")) / "analysis_results/llm_judges"
LABELS = {"RELEVANT", "UNCERTAIN", "NOT_RELEVANT"}
ORDER = ("GPT-5.6 Sol", "GPT-6.2 Astra", "Claude Sonnet 5.5", "Gemini 4 Neon")


def read(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def write(name: str, rows: list[dict]) -> None:
    if not rows:
        raise ValueError(f"No rows for {name}")
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / name).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def kappa(first: list[str], second: list[str], binary: bool = False) -> float:
    if len(first) != len(second) or not first:
        raise ValueError("Judge labels have different or empty populations")
    if binary:
        first = ["yes" if x == "RELEVANT" else "no" for x in first]
        second = ["yes" if x == "RELEVANT" else "no" for x in second]
    n = len(first)
    a, b = Counter(first), Counter(second)
    observed = sum(x == y for x, y in zip(first, second)) / n
    expected = sum(a[x] * b[x] for x in a.keys() | b.keys()) / (n * n)
    return (observed - expected) / (1 - expected) if expected < 1 else 1.0


def checked(labels: list[str], expected: int) -> list[str]:
    if len(labels) != expected or any(label not in LABELS for label in labels):
        raise ValueError("Incomplete or invalid judge labels")
    return labels


def embedding_judges() -> tuple[list[dict[str, str]], dict[str, list[str]]]:
    source = read(EMBEDDING / "second_judge_labels.csv")
    shown = [row for part in range(1, 5)
             for row in read(EMBEDDING / "for_judges" / f"pares_paper_parte{part}.csv")]
    if len(source) != 1048 or len(shown) != len(source):
        raise ValueError("Expected 1048 embedding pairs")
    for original, displayed in zip(source, shown):
        if any(original[key] != displayed[key] for key in ("case_id", "attack_id", "nice_task_id")):
            raise ValueError("Judge response order differs from the displayed pair order")
    names = {
        "GPT-5.6 Sol": [row["judge1_label"] for row in source],
        "GPT-6.2 Astra": [row["label"] for row in read(EMBEDDING / "chatgpt_pares_paper.csv")],
        "Claude Sonnet 5.5": [row["judge2_label"] for row in source],
        "Gemini 4 Neon": [row["label"] for row in read(EMBEDDING / "gemini_pares_paper.csv")],
    }
    for name, labels in names.items():
        checked(labels, len(source))
        if name in ("GPT-6.2 Astra", "Gemini 4 Neon"):
            file = "chatgpt_pares_paper.csv" if name == "GPT-6.2 Astra" else "gemini_pares_paper.csv"
            if [row["case_id"] for row in read(EMBEDDING / file)] != [row["case_id"] for row in source]:
                raise ValueError(f"Case order differs in {file}")
    return source, names


def embedding_metrics(source: list[dict[str, str]], judges: dict[str, list[str]]) -> None:
    rows = []
    for i, first in enumerate(ORDER):
        for second in ORDER[i + 1:]:
            rows.append({"judge_a": first, "judge_b": second, "pairs": len(source),
                         "kappa_3": kappa(judges[first], judges[second]),
                         "kappa_strict": kappa(judges[first], judges[second], True)})
    write("judge_kappa.csv", rows)

    mapping = read(ROOT / "scenario/output/analysis_results/attack_nice_embedding_variant_comparison/chatgpt 5.6/variant_comparison_candidates_evaluated.csv")
    source_keys = [(r["case_id"], r["attack_id"], r["nice_task_id"]) for r in source]
    lookup = {key: i for i, key in enumerate(source_keys)}
    if len(lookup) != len(source) or { (r["case_id"], r["attack_id"], r["nice_task_id"]) for r in mapping } != set(lookup):
        raise ValueError("Archived judge pairs do not match the retrieval audit")
    cases = sorted({r["case_id"] for r in mapping})
    metrics = []
    for name in ORDER:
        for model, slug in (("ATTACK-BERT", "attack_bert"), ("MiniLM", "minilm")):
            for variant in "ABC":
                rank = f"{slug}_{variant.lower()}_rank"
                precisions = []
                for case in cases:
                    selected = [r for r in mapping if r["case_id"] == case and r[rank]]
                    if len(selected) != 10:
                        raise ValueError(f"Incomplete Top-10 for {model} {variant} {case}")
                    precisions.append(sum(judges[name][lookup[(r["case_id"], r["attack_id"], r["nice_task_id"])]] == "RELEVANT" for r in selected) / 10)
                metrics.append({"judge": name, "model": model, "variant": variant,
                                "cases": len(cases), "p_at_10_strict": sum(precisions) / len(precisions)})
    write("judge_retrieval_metrics.csv", metrics)


def bridge_metrics() -> None:
    key = {row["id"]: row for row in read(BRIDGE / "judge_key_42roles_NO_ENVIAR.csv")}
    if len(key) != 160:
        raise ValueError("Expected 160 bridge judge pairs")
    labels = {}
    rows = []
    for name, file in (("GPT-6.2 Astra", "chatgpt.csv"),
                       ("Claude Sonnet 5.5", "claude.csv"),
                       ("Gemini 4 Neon", "gemini.csv")):
        answers = {r["id"]: r["label"].strip().lower() for r in read(BRIDGE / file)}
        if set(answers) != set(key) or any(x not in {"yes", "context", "no"} for x in answers.values()):
            raise ValueError(f"Incomplete bridge judge file: {file}")
        labels[name] = answers
        for kind in ("role", "task"):
            for proposed in ("1", "0"):
                ids = [i for i, r in key.items() if r["kind"] == kind and r["proposed"] == proposed]
                if len(ids) != 40:
                    raise ValueError(f"Expected 40 bridge pairs per cell: {kind}, {proposed}")
                yes = sum(answers[i] == "yes" for i in ids)
                rows.append({"judge": name, "kind": kind, "proposed": proposed,
                             "pairs": len(ids), "strict_yes": yes, "strict_yes_pct": yes / len(ids) * 100})
    write("bridge_judge_rates.csv", rows)
    agreement = []
    for i, first in enumerate(list(labels)):
        for second in list(labels)[i + 1:]:
            a = [labels[first][j] for j in key]
            b = [labels[second][j] for j in key]
            # Use the same nominal kappa formula, without binarizing yes/context/no.
            agreement.append({"judge_a": first, "judge_b": second, "pairs": len(key),
                              "kappa_3": kappa(a, b)})
    write("bridge_judge_kappa.csv", agreement)


def repeats(source: list[dict[str, str]], judges: dict[str, list[str]]) -> None:
    rows = []
    for sample in ("repeat_200", "repeat_1048"):
        folder = EMBEDDING / sample
        idmap = read(folder / "idmap_NO_ENVIAR.csv")
        indices = []
        if sample == "repeat_200":
            lookup = {(r["case_id"], r["attack_id"], r["nice_task_id"]): i for i, r in enumerate(source)}
            indices = [lookup[(r["case_id"], r["attack_id"], r["nice_task_id"])] for r in idmap]
            ids = [r["id"] for r in idmap]
        else:
            indices = [int(r["orig_index"]) for r in idmap]
            ids = [r["new_id"] for r in idmap]
            if any(source[i]["case_id"] != r["case_id"] or source[i]["nice_task_id"] != r["nice_task_id"]
                   for i, r in zip(indices, idmap)):
                raise ValueError("Full repeat id map does not match original pairs")
        if len(set(indices)) != len(indices) or len(indices) != int(sample.split("_")[1]):
            raise ValueError(f"Invalid repeat id map: {sample}")
        for name, file in (("GPT-6.2 Astra", "chatgpt_repeat.csv"),
                           ("Claude Sonnet 5.5", "claude_repeat.csv"),
                           ("Gemini 4 Neon", "gemini_repeat.csv")):
            response = {r["id"]: r["label"] for r in read(folder / file)}
            if set(response) != set(ids):
                raise ValueError(f"Incomplete repeat: {sample}/{file}")
            first = [judges[name][i] for i in indices]
            second = checked([response[i] for i in ids], len(ids))
            rows.append({"sample": sample, "judge": name, "pairs": len(ids),
                         "agreement": sum(a == b for a, b in zip(first, second)) / len(ids),
                         "kappa_3": kappa(first, second), "kappa_strict": kappa(first, second, True)})
    write("judge_repeat_stability.csv", rows)


def main() -> None:
    source, judges = embedding_judges()
    embedding_metrics(source, judges)
    bridge_metrics()
    repeats(source, judges)
    print("Recomputed archived judge agreement, retrieval, bridge, and repeat metrics")


if __name__ == "__main__":
    main()
