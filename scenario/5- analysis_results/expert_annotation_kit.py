"""Expert annotation kit for Section 6.1.2 (COSE-D-26-05608 revision).

Step 1 - draw the stratified sample (blind file for annotators + key file):
    python expert_annotation_kit.py sample judge_labels.csv --n 200 --seed 20261124

    judge_labels.csv needs one row per (model, variant, technique, task) with columns:
        model, variant, attack_id, task_id, rank, judge_label
    judge_label in {Relevant, Uncertain, Not-Relevant}.
    Output: sample_blind.csv (pair_id, attack_id, task_id -> to annotate)
            sample_key.csv   (pair_id + hidden judge label / models / variants)

Step 2 - after annotation, compute all statistics reported in the paper:
    python expert_annotation_kit.py stats sample_key.csv annotations.csv

    annotations.csv columns: pair_id, ann1, ann2, adjudicated
Step 3 - judge sensitivity over all 1,048 pairs:
    python expert_annotation_kit.py judges judge_labels.csv judge2_labels.csv
"""
import argparse
import numpy as np
import pandas as pd

LABELS = ["Relevant", "Uncertain", "Not-Relevant"]


def kappa(a, b, labels):
    a, b = pd.Series(a).reset_index(drop=True), pd.Series(b).reset_index(drop=True)
    cm = pd.crosstab(a, b).reindex(index=labels, columns=labels, fill_value=0).to_numpy(float)
    n = cm.sum()
    po = np.trace(cm) / n
    pe = (cm.sum(0) * cm.sum(1)).sum() / n**2
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def strict(x):
    return pd.Series(x).map(lambda v: "pos" if v == "Relevant" else "neg")


def sample(args):
    df = pd.read_csv(args.judge_labels)
    pairs = (df.groupby(["attack_id", "task_id"])
               .agg(judge_label=("judge_label", "first"),
                    models=("model", lambda s: ";".join(sorted(set(s)))),
                    variants=("variant", lambda s: ";".join(sorted(set(map(str, s))))))
               .reset_index())
    rng = np.random.default_rng(args.seed)
    share = pairs.judge_label.value_counts(normalize=True)
    parts = []
    for lab, frac in share.items():
        sub = pairs[pairs.judge_label == lab]
        k = int(round(frac * args.n))
        # favour pairs retrieved by both models so that both are represented
        w = sub.models.str.count(";").add(1).to_numpy(float)
        idx = rng.choice(len(sub), size=min(k, len(sub)), replace=False, p=w / w.sum())
        parts.append(sub.iloc[idx])
    s = pd.concat(parts).sample(frac=1, random_state=args.seed).reset_index(drop=True)
    s.insert(0, "pair_id", [f"P{i:04d}" for i in range(1, len(s) + 1)])
    s[["pair_id", "attack_id", "task_id"]].to_csv("sample_blind.csv", index=False)
    s.to_csv("sample_key.csv", index=False)
    print(s.judge_label.value_counts(), "\nwritten sample_blind.csv / sample_key.csv")


def stats(args):
    key = pd.read_csv(args.key)
    ann = pd.read_csv(args.annotations)
    d = key.merge(ann, on="pair_id")
    out = {
        "n": len(d),
        "kappa_annotators_3": kappa(d.ann1, d.ann2, LABELS),
        "kappa_annotators_strict": kappa(strict(d.ann1), strict(d.ann2), ["pos", "neg"]),
        "kappa_judge_ref_3": kappa(d.judge_label, d.adjudicated, LABELS),
        "kappa_judge_ref_strict": kappa(strict(d.judge_label), strict(d.adjudicated), ["pos", "neg"]),
        "raw_agreement_annotators": float((d.ann1 == d.ann2).mean()),
    }
    j, r = strict(d.judge_label) == "pos", strict(d.adjudicated) == "pos"
    out["judge_precision_strict"] = float((j & r).sum() / max(j.sum(), 1))
    out["judge_recall_strict"] = float((j & r).sum() / max(r.sum(), 1))
    print(pd.Series(out).round(3).to_string())
    print("\nJudge (rows) vs adjudicated reference (columns):")
    print(pd.crosstab(d.judge_label, d.adjudicated).reindex(index=LABELS, columns=LABELS, fill_value=0))
    # Expert-reference precision of each model on the subsample (strict)
    for m in ["attack_bert", "minilm"]:
        sub = d[d.models.str.contains(m, case=False)]
        if len(sub):
            print(f"strict precision of {m} pairs on subsample: {(strict(sub.adjudicated) == 'pos').mean():.3f} (n={len(sub)})")


def judges(args):
    """Agreement between two judge configurations over all unique pairs."""
    j1 = pd.read_csv(args.judge1).drop_duplicates(["attack_id", "task_id"])
    j2 = pd.read_csv(args.judge2).drop_duplicates(["attack_id", "task_id"])
    m = j1.merge(j2, on=["attack_id", "task_id"], suffixes=("_1", "_2"))
    print(f"pairs={len(m)}  kappa 3-label={kappa(m.judge_label_1, m.judge_label_2, LABELS):.3f}  "
          f"kappa strict={kappa(strict(m.judge_label_1), strict(m.judge_label_2), ['pos', 'neg']):.3f}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    a = sp.add_parser("sample"); a.add_argument("judge_labels"); a.add_argument("--n", type=int, default=200); a.add_argument("--seed", type=int, default=20261124)
    b = sp.add_parser("stats"); b.add_argument("key"); b.add_argument("annotations")
    c = sp.add_parser("judges"); c.add_argument("judge1"); c.add_argument("judge2")
    args = ap.parse_args()
    {"sample": sample, "stats": stats, "judges": judges}[args.cmd](args)
