"""Consensus preserves raw votes and ignores abstentions."""
from collections import Counter
from itertools import combinations

LABELS = ("DIRECTLY_RELEVANT", "CONTEXT_DEPENDENT", "NOT_RELEVANT", "UNABLE_TO_ASSESS")
VALID_LABELS = LABELS[:3]


def summarize(labels):
    counts = Counter(x for x in labels if x in VALID_LABELS)
    return from_counts(counts)


def from_counts(counts):
    counts = {k: int(counts.get(k, 0)) for k in VALID_LABELS}
    n = sum(counts.values())
    largest = max(counts.values(), default=0)
    # Three distinct valid labels trigger expansion. At 4 votes a 2/1/1 split
    # stays open; at 5 votes only a strict majority (>=3) produces consensus.
    target = 5 if n >= 3 and largest <= n / 2 else 3
    if n >= 4:
        target = 5
    complete = n >= target
    winner = next((k for k, v in counts.items() if v > n / 2), None)
    return {"valid_count": n, "target": target, "complete": complete,
            "consensus_label": winner if complete else None,
            "disagreement": sum(v > 0 for v in counts.values()) > 1,
            "unresolved": complete and winner is None}


def agreement(units):
    """Nominal alpha with variable raters, coincident-pair weighting; no skips.

    Units with fewer than two valid ratings do not contribute to alpha.
    Percent agreement is micro pairwise agreement (not unanimity rate).
    """
    units = [[v for v in unit if v in VALID_LABELS] for unit in units]
    units = [u for u in units if len(u) >= 2]
    equal = total = 0
    observed_disagreement = 0.0
    marginals = Counter()
    for unit in units:
        counts = Counter(unit)
        m = len(unit)
        marginals.update(counts)
        observed_disagreement += (m * m - sum(c * c for c in counts.values())) / (m - 1)
        for a, b in combinations(unit, 2):
            total += 1
            equal += a == b
    n = sum(marginals.values())
    expected = (n * n - sum(c * c for c in marginals.values())) / (n - 1) if n > 1 else 0
    alpha = 1 - observed_disagreement / expected if expected and len(units) >= 2 else None
    return {"pairwise_agreement": equal / total if total else None,
            "krippendorff_alpha": alpha, "comparable_pairs": total, "comparable_units": len(units)}
