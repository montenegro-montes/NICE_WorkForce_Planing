#!/usr/bin/env python3
"""judge_sample: muestra a ciegas para que jueces fuertes (Claude, ChatGPT...) verifiquen el mapeo.

  make   -> judge_sample.csv (ciego: sin decir si el par fue propuesto) + judge_key.csv (clave)
  score  -> compara las etiquetas de uno o varios jueces con la clave y entre si

Uso:
  python3 judge_sample.py make --roles X_roles.csv --tasks X_tasks.csv --out judge --n-roles 150 --n-tasks 150
  (cada juez rellena la columna 'label' con: yes / context / no)
  python3 judge_sample.py score --key judge/judge_key.csv --labels judge/claude.csv judge/chatgpt.csv

Coloca este script junto a bridge_map.py (usa sus rutas a ATT&CK y NICE).
"""
import argparse
import csv
import os
import random
import sys
from collections import defaultdict

import bridge_map as bm


def load_roles_file(path):
    return {(r["attack_id"], r["role_id"]) for r in csv.DictReader(open(path, encoding="utf-8"))}


def load_tasks_file(path):
    out = {}
    for r in csv.DictReader(open(path, encoding="utf-8")):
        out[(r["attack_id"], r["nice_task_id"], r["role_id"])] = r.get("label") or ("DIRECTLY_RELEVANT" if int(r.get("direct_votes") or 0) > 0 else "CONTEXT_DEPENDENT")
    return out


def cmd_make(a):
    rng = random.Random(a.seed)
    tech, _mit, _det = bm.load_attack()
    role_ids = a.role_ids.split(",") if a.role_ids else bm.DEFAULT_ROLES
    import bridge_roles as br
    nice = br.load_nice(role_ids)
    proposed_roles = load_roles_file(a.roles)
    techs = sorted({t for t, _ in proposed_roles})
    uni_roles = {(t, r) for t in techs for r in role_ids}
    pos_r = sorted(proposed_roles)
    neg_r = sorted(uni_roles - proposed_roles)
    half = a.n_roles // 2
    sel_r = [(k, 1) for k in rng.sample(pos_r, min(half, len(pos_r)))] + \
            [(k, 0) for k in rng.sample(neg_r, min(a.n_roles - half, len(neg_r)))]
    props_t = load_tasks_file(a.tasks) if a.tasks else {}
    uni_t = {(t, task, r) for t in techs for r in role_ids for task, _ in nice[r]["tasks"]}
    # los pares tarea-rol negativos solo se toman dentro de los roles elegidos para esa tecnica
    cand_t = {(t, task, r) for (t, task, r) in uni_t if (t, r) in proposed_roles}
    pos_t = sorted(set(props_t) & cand_t)
    neg_t = sorted(cand_t - set(props_t))
    halft = a.n_tasks // 2
    sel_t = [(k, 1) for k in rng.sample(pos_t, min(halft, len(pos_t)))] + \
            [(k, 0) for k in rng.sample(neg_t, min(a.n_tasks - halft, len(neg_t)))]
    rows = [("role", k, p) for k, p in sel_r] + [("task", k, p) for k, p in sel_t]
    rng.shuffle(rows)
    os.makedirs(a.out, exist_ok=True)
    task_txt = {(r, t): txt for r, v in nice.items() for t, txt in v["tasks"]}
    with open(os.path.join(a.out, "judge_sample.csv"), "w", newline="", encoding="utf-8") as f, \
            open(os.path.join(a.out, "judge_key.csv"), "w", newline="", encoding="utf-8") as g:
        w = csv.writer(f)
        kw = csv.writer(g)
        w.writerow(["id", "kind", "attack_id", "attack_name", "attack_description", "role", "role_description",
                    "nice_task", "question", "label"])
        kw.writerow(["id", "kind", "attack_id", "role_id", "nice_task_id", "proposed", "model_label"])
        for i, (kind, k, p) in enumerate(rows, 1):
            t = k[0]
            desc = " ".join(tech[t].get("description", "").split())[:700]
            name = tech[t]["name"]
            if kind == "role":
                _, r = k
                w.writerow([i, "role", t, name, desc, nice[r]["title"], nice[r]["text"], "",
                            "Would people in this work role be directly involved in detecting, investigating, "
                            "responding to, recovering from or mitigating this ATT&CK technique? "
                            "Answer yes / context (only in some situations) / no.", ""])
                kw.writerow([i, "role", t, r, "", p, ""])
            else:
                _, task, r = k
                w.writerow([i, "task", t, name, desc, nice[r]["title"], "", task_txt[(r, task)],
                            "Is this NICE task something a defender performs to handle this ATT&CK technique? "
                            "Answer yes (specifically about it) / context (only some situations) / no.", ""])
                kw.writerow([i, "task", t, r, task, p, props_t.get(k, "")])
    print(f"{len(sel_r)} pares tecnica-rol y {len(sel_t)} tecnica-tarea -> {a.out}/judge_sample.csv "
          f"(clave en judge_key.csv, no se la des a los jueces)")


def kappa(x, y):
    keys = [k for k in x if k in y]
    if not keys:
        return float("nan"), 0
    n = len(keys)
    po = sum(x[k] == y[k] for k in keys) / n
    cats = set(x[k] for k in keys) | set(y[k] for k in keys)
    pe = sum((sum(x[k] == c for k in keys) / n) * (sum(y[k] == c for k in keys) / n) for c in cats)
    return ((po - pe) / (1 - pe) if pe < 1 else float("nan")), n


def cmd_score(a):
    key = {r["id"]: r for r in csv.DictReader(open(a.key, encoding="utf-8"))}
    judges = {}
    for p in a.labels:
        lab = {}
        for r in csv.DictReader(open(p, encoding="utf-8")):
            v = (r.get("label") or "").strip().lower()
            if v in ("yes", "context", "no"):
                lab[r["id"]] = v
        judges[os.path.basename(p)] = lab
    for name, lab in judges.items():
        print(f"\n== juez {name}: {len(lab)} etiquetas ==")
        for kind in ("role", "task"):
            tp = fp = fn = tn = 0
            for i, v in lab.items():
                k = key.get(i)
                if not k or k["kind"] != kind:
                    continue
                rel = v in ("yes", "context")
                prop = k["proposed"] == "1"
                tp += prop and rel
                fp += prop and not rel
                fn += (not prop) and rel
                tn += (not prop) and not rel
            if tp + fp + fn + tn:
                prec = tp / max(1, tp + fp)
                print(f"  {kind}: de lo propuesto, el juez ve relevante {tp}/{tp + fp} ({prec:.0%}); "
                      f"de lo NO propuesto, el juez ve relevante {fn}/{fn + tn} ({fn / max(1, fn + tn):.0%})")
    names = list(judges)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            k, n = kappa(judges[names[i]], judges[names[j]])
            kb, nb = kappa({a_: ("no" if v == "no" else "si") for a_, v in judges[names[i]].items()},
                           {a_: ("no" if v == "no" else "si") for a_, v in judges[names[j]].items()})
            print(f"\nacuerdo {names[i]} vs {names[j]} (n={n}): kappa 3 clases {k:.2f}, kappa relevante/no {kb:.2f}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd")
    m = sp.add_parser("make")
    m.add_argument("--roles", required=True)
    m.add_argument("--tasks")
    m.add_argument("--out", required=True)
    m.add_argument("--n-roles", type=int, default=150, dest="n_roles")
    m.add_argument("--n-tasks", type=int, default=150, dest="n_tasks")
    m.add_argument("--role-ids", dest="role_ids")
    m.add_argument("--seed", type=int, default=1)
    m.set_defaults(fn=cmd_make)
    s = sp.add_parser("score")
    s.add_argument("--key", required=True)
    s.add_argument("--labels", nargs="+", required=True)
    s.set_defaults(fn=cmd_score)
    a = ap.parse_args()
    if not a.cmd:
        ap.print_help()
        return
    a.fn(a)


if __name__ == "__main__":
    main()
