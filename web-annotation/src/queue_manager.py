"""Server-only sampling. Hidden metadata never enters the rendering contract."""
import hashlib
import random
from .consensus import from_counts

WEIGHTS = {"AI_UNCERTAIN": 0.70, "AI_RELEVANT": 0.15, "AI_NOT_RELEVANT": 0.15}


def select_pair(pairs, counts, seen, seed):
    groups = {key: [] for key in WEIGHTS}
    for pair in pairs:
        status = from_counts(counts.get(pair["pair_id"], {}))
        if pair["pair_id"] not in seen and not status["complete"]:
            groups[pair.get("prelabel", "AI_UNCERTAIN")].append((pair, status))
    available = [g for g in WEIGHTS if groups[g]]
    if not available:
        return None
    group = random.Random(str(seed)).choices(available, [WEIGHTS[g] for g in available])[0]

    def priority(item):
        p, s = item
        rank = p.get("candidate_rank")
        tier = 0 if rank == 1 else 1 if rank is not None and rank <= 5 else 2
        distance = p.get("threshold_distance")
        tie = hashlib.sha256(f"{seed}:{p['pair_id']}".encode()).hexdigest()
        return (s["valid_count"], tier, -int(p.get("model_disagreement", False)),
                distance if distance is not None else float("inf"), tie)

    return min(groups[group], key=priority)[0]
