#!/usr/bin/env python3
"""bridge_roles: mapeo ATT&CK -> NICE en dos pasos, sin embeddings.

Paso 1 (roles): para cada técnica (con sus mitigaciones y detecciones oficiales) el LLM decide
         sí/no para cada rol de trabajo de una lista corta (~12), en orden aleatorio por técnica.
Paso 2 (tareas): solo dentro de los roles elegidos, el LLM puntúa CADA tarea del rol
         (0 no, 1 contexto, 2 directa), también en orden aleatorio.

Usa las funciones de bridge_map.py (misma carpeta). Solo librería estándar.
Ejemplo (Ollama):
  export OPENAI_API_KEY=ollama OPENAI_BASE_URL=http://localhost:11434/v1
  python3 bridge_roles.py run --model openai:llama3.1:8b --techniques T1204.002,T1112 --out roles_out
  python3 bridge_roles.py run --model openai:llama3.1:8b --years 2025 --out roles_out --workers 2
"""
import argparse
import csv
import json
import os
import random
import re
import string
import sys
import threading
import time
import urllib.error
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

import bridge_map as bm

VERSION = "bridge_roles v3 (2026-11-27): + --roles all|new, --role-blocks, --roles-only"

ROLE_SYS = (
    "You are a cybersecurity workforce expert. You get a MITRE ATT&CK technique (with its official "
    "mitigations and detection strategy) and a list of NICE work roles labeled with letters. "
    "For EACH role decide whether people in that role would be directly involved, in real work, in "
    "detecting, investigating, responding to, recovering from or mitigating this technique. "
    "1 = yes, it is clearly part of their work; 0 = no. Do not mark a role only because it is "
    "related to security in general. Answer with JSON only, one entry per letter, "
    'for example {"A": 0, "B": 1, "C": 0}.'
)
TASK_SYS = (
    "You are a cybersecurity workforce expert. You get a MITRE ATT&CK technique (with its official "
    "mitigations and detection strategy) and the numbered tasks of ONE NICE work role. "
    "For EACH task decide: 2 = the task is specifically about handling this technique (its behavior, "
    "artifacts, mitigations or detections); 1 = it helps only in some contexts or indirectly; "
    "0 = unrelated. Generic management, privacy or procurement tasks are 0. Most tasks are usually 0. "
    'Answer with JSON only, one entry per task number, for example {"1": 0, "2": 2, "3": 0}.'
)

LOCK = threading.Lock()


def load_nice(role_ids):
    d = json.load(open(bm.NICE_JSON, encoding="utf-8"))
    el = {e["element_identifier"]: e for e in d["elements"]}
    roles = {}
    for rid in role_ids:
        e = el[rid]
        roles[rid] = {"title": e["title"], "text": " ".join(e.get("text", "").split())[:350], "tasks": []}
    for r in d["relationships"]:
        s, t = r["source_element_identifier"], r["dest_element_identifier"]
        if s in roles and t in el and el[t]["element_type"] == "task":
            roles[s]["tasks"].append((t, " ".join(el[t]["text"].split())))
    for r in roles.values():
        r["tasks"] = sorted(set(r["tasks"]))
    return roles


def resolve_roles(arg):
    """'all' = los 42 roles; 'new' = los 30 que no estan en DEFAULT_ROLES; o ids separados por comas."""
    if not arg:
        return list(bm.DEFAULT_ROLES)
    if arg in ("all", "new"):
        d = json.load(open(bm.NICE_JSON, encoding="utf-8"))
        ids = sorted(e["element_identifier"] for e in d["elements"] if e["element_type"] == "work_role")
        return [r for r in ids if arg == "all" or r not in bm.DEFAULT_ROLES]
    return arg.split(",")


def blocks_of(ids, size):
    """Parte la lista en bloques casi iguales de como mucho `size` roles (0 = un solo bloque)."""
    ids = sorted(ids)
    if not size or len(ids) <= size:
        return [ids]
    n = -(-len(ids) // size)
    k = -(-len(ids) // n)
    return [ids[i:i + k] for i in range(0, len(ids), k)]


def ask(spec, system, user, mock_keys):
    provider, model = spec.split(":", 1)
    if provider == "mock":
        return json.dumps({k: (2 if i % 5 == 0 else 0) for i, k in enumerate(mock_keys)})
    for attempt in range(4):
        try:
            raw = bm.PROVIDERS[provider](model, system, user)
            if os.environ.get("BRIDGE_DEBUG"):
                print("  [RAW] " + repr(raw[:300]), file=sys.stderr, flush=True)
            return raw
        except urllib.error.HTTPError as e:
            if e.code == 404:
                sys.exit(f"{spec}: modelo no encontrado en Ollama. Haz 'ollama pull {model}'.")
            if e.code in (401, 403):
                sys.exit(f"{spec}: la API rechazo la clave ({e.code}).")
            print(f"  aviso: HTTP {e.code}", file=sys.stderr, flush=True)
            time.sleep(2 ** attempt)
        except (urllib.error.URLError, ValueError, KeyError, TimeoutError) as e:
            print(f"  aviso: intento {attempt + 1}/4 fallo: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            time.sleep(2 ** attempt)
    return None


def parse_levels(text, valid):
    """Devuelve {clave: nivel} para las claves validas. Tolera JSON roto."""
    if text is None:
        return None
    out = {}
    m = re.search(r"\{.*\}", text, re.S)
    if m:
        try:
            for k, v in json.loads(m.group(0)).items():
                out[str(k).strip().upper()] = int(re.sub(r"\D", "", str(v)) or 0)
        except (ValueError, AttributeError, TypeError):
            out = {}
    if not out:
        for k, v in re.findall(r'"?([A-Za-z0-9]+)"?\s*:\s*"?([0-9])', text):
            out[k.upper()] = int(v)
    res = {k: v for k, v in out.items() if k in valid}
    return res if len(res) >= 0.7 * len(valid) else None  # respuesta incompleta = no fiable


def step_roles(spec, info, tid, roles, seed, passes):
    ids = sorted(roles)
    final = {r: 1 for r in ids}
    for p in range(passes):
        rng = random.Random(f"{tid}|roles|{seed}|{p}")
        order = ids[:]
        rng.shuffle(order)
        letters = {string.ascii_uppercase[i]: r for i, r in enumerate(order)}
        listing = "\n".join(f"{L}. {roles[r]['title']}: {roles[r]['text']}" for L, r in letters.items())
        user = f"{info}\n\nNICE work roles:\n{listing}"
        res = parse_levels(ask(spec, ROLE_SYS, user, list(letters)), set(letters))
        if res is None:
            return None
        for L, r in letters.items():
            final[r] = min(final[r], 1 if res.get(L, 0) >= 1 else 0)
    return [r for r in ids if final[r]]


def step_tasks(spec, info, tid, rid, role, seed, passes):
    tasks = role["tasks"]
    final = {t: 2 for t, _ in tasks}
    for p in range(passes):
        rng = random.Random(f"{tid}|{rid}|{seed}|{p}")
        order = tasks[:]
        rng.shuffle(order)
        nums = {str(i): t for i, (t, _) in enumerate(order, 1)}
        listing = "\n".join(f"{i}. {txt}" for i, (t, txt) in enumerate(order, 1))
        user = f"{info}\n\nTasks of the work role \"{role['title']}\":\n{listing}"
        res = parse_levels(ask(spec, TASK_SYS, user, list(nums)), set(nums))
        if res is None:
            return None
        for n, t in nums.items():
            final[t] = min(final[t], min(2, res.get(n, 0)))
    return final


def cmd_run(a):
    print(f"[{VERSION}]", flush=True)
    tech, mit, det = bm.load_attack()
    techs = a.techniques.split(",") if a.techniques else bm.scenario_techniques(a.years.split(","))
    techs = [t for t in techs if t in tech]
    if a.limit:
        techs = techs[: a.limit]
    role_ids = resolve_roles(a.roles)
    roles = load_nice(role_ids)
    blocks = blocks_of(role_ids, a.role_blocks)
    print(f"{len(techs)} tecnicas, {len(roles)} roles, {sum(len(r['tasks']) for r in roles.values())} tareas "
          f"(con repeticiones entre roles), passes={a.passes}", flush=True)
    os.makedirs(a.out, exist_ok=True)
    spec = a.model
    base = os.path.join(a.out, bm.safe(spec))
    fr, ft, fd = base + "_roles.csv", base + "_tasks.csv", base + ".done"
    done = set(open(fd).read().split()) if os.path.exists(fd) else set()
    chosen = defaultdict(list)
    if os.path.exists(fr):
        for r in csv.DictReader(open(fr, encoding="utf-8")):
            chosen[r["attack_id"]].append(r["role_id"])
    for p, head in ((fr, ["attack_id", "role_id", "role_title", "model"]),
                    (ft, ["attack_id", "nice_task_id", "label", "role_id", "model"])):
        if not os.path.exists(p):
            with open(p, "w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(head)
    infos = {t: bm.technique_info(t, tech, mit, det) for t in techs}

    def work(tid):
        info = infos[tid]
        if f"R:{tid}" not in done:
            sel = []
            for bi, blk in enumerate(blocks):
                part = step_roles(spec, info, tid, {r: roles[r] for r in blk}, a.seed, a.passes)
                if part is None:
                    print(f"  {tid}: paso roles fallo, se reintentara al relanzar", flush=True)
                    return
                if len(part) > a.max_roles:
                    print(f"  {tid}: DESCARTADO paso roles (bloque {bi + 1}: {len(part)} de {len(blk)} roles: "
                          f"respuesta poco fiable)", flush=True)
                    part = []
                sel += part
            with LOCK:
                with open(fr, "a", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    for r in sel:
                        w.writerow([tid, r, roles[r]["title"], spec])
                open(fd, "a").write(f"R:{tid}\n")
            chosen[tid] = sel
            print(f"  {tid}: roles -> {', '.join(roles[r]['title'] for r in sel) or 'ninguno'}", flush=True)
        if a.roles_only:
            return
        for rid in chosen[tid]:
            key = f"T:{tid}:{rid}"
            if key in done:
                continue
            lev = step_tasks(spec, info, tid, rid, roles[rid], a.seed, a.passes)
            if lev is None:
                print(f"  {tid} {rid}: paso tareas fallo, se reintentara al relanzar", flush=True)
                continue
            n_sel = sum(1 for v in lev.values() if v)
            if len(roles[rid]["tasks"]) >= 15 and n_sel > a.max_frac * len(roles[rid]["tasks"]):
                print(f"  {tid} {rid}: DESCARTADO ({n_sel} de {len(roles[rid]['tasks'])} tareas: poco fiable)", flush=True)
                lev = {t: 0 for t in lev}
            with LOCK:
                with open(ft, "a", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    for t, v in lev.items():
                        if v:
                            w.writerow([tid, t, "DIRECTLY_RELEVANT" if v == 2 else "CONTEXT_DEPENDENT", rid, spec])
                open(fd, "a").write(key + "\n")
            print(f"  {tid} {rid}: {sum(v == 2 for v in lev.values())} directas, "
                  f"{sum(v == 1 for v in lev.values())} contexto", flush=True)

    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        list(ex.map(work, techs))
    print(f"{spec}: escrito {ft} y {fr}")


def cmd_compare(a):
    """Compara un CSV de tareas con un piloto (attack_id,nice_task_id,label) en las tecnicas comunes."""
    mine = defaultdict(set)
    for r in csv.DictReader(open(a.tasks, encoding="utf-8")):
        mine[r["attack_id"]].add(r["nice_task_id"])
    pil = defaultdict(dict)
    for r in csv.DictReader(open(a.pilot, encoding="utf-8")):
        pil[r["attack_id"]][r["nice_task_id"]] = r["label"]
    tp = n = np_ = pdir = pdirhit = 0
    for t, d in pil.items():
        if t not in mine:
            continue
        L, P = mine[t], set(d)
        D = {k for k, v in d.items() if v.startswith("DIR")}
        print(f"{t}: modelo {len(L)} | piloto {len(P)} (dir {len(D)}) | comunes {len(L & P)} | dir recuperadas {len(D & L)}")
        tp += len(L & P); n += len(L); np_ += len(P); pdir += len(D); pdirhit += len(D & L)
    if n:
        print(f"TOTAL precision {tp / n:.2f}  recall {tp / max(1, np_):.2f}  dir recuperadas {pdirhit}/{pdir}")


def _kappa(a, b, universe):
    n = len(universe)
    if not n:
        return float("nan")
    both = len(a & b)
    neither = n - len(a | b)
    po = (both + neither) / n
    pa, pb = len(a) / n, len(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return (po - pe) / (1 - pe) if pe < 1 else float("nan")


def cmd_consensus(a):
    """Junta varias ejecuciones (carpetas de run) y deja lo que eligen al menos --min-votes modelos."""
    models = []  # (nombre, roles{(t,r)}, tareas{(t,task,role)->nivel})
    # each --dirs entry is one model; several run folders of the same model are joined with '+'
    # (e.g. roles_llama+roles_llama_2024+roles_llama_new)
    for group in a.dirs:
        roles, tasks, name = set(), {}, None
        for d in group.split("+"):
            for fn in sorted(os.listdir(d)):
                if fn.endswith("_roles.csv"):
                    name = fn[: -len("_roles.csv")]
                    roles |= {(r["attack_id"], r["role_id"]) for r in csv.DictReader(open(os.path.join(d, fn), encoding="utf-8"))}
                    tf = os.path.join(d, name + "_tasks.csv")
                    if os.path.exists(tf):
                        for r in csv.DictReader(open(tf, encoding="utf-8")):
                            tasks[(r["attack_id"], r["nice_task_id"], r["role_id"])] = r["label"]
        if name:
            models.append((name, roles, tasks))
    if len(models) < 2:
        sys.exit("hacen falta al menos 2 modelos (carpetas con *_roles.csv)")
    techs = set()
    for _, ro, _ in models:
        techs |= {t for t, _r in ro}
    allroles = sorted({r for _, ro, _ in models for _t, r in ro})
    universe = {(t, r) for t in techs for r in allroles}
    print(f"{len(models)} modelos, {len(techs)} tecnicas")
    for i in range(len(models)):
        for j in range(i + 1, len(models)):
            x, y = models[i][1], models[j][1]
            print(f"  roles {models[i][0]} vs {models[j][0]}: Jaccard {len(x & y) / max(1, len(x | y)):.2f}  "
                  f"kappa {_kappa(x, y, universe):.2f}")
    votes = defaultdict(int)
    for _, ro, _ in models:
        for k in ro:
            votes[k] += 1
    cons = sorted(k for k, v in votes.items() if v >= a.min_votes)
    tvotes = defaultdict(list)
    for _, _, ta in models:
        for k, lab in ta.items():
            tvotes[k].append(lab)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "consensus_roles.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["attack_id", "role_id", "votes", "models"])
        for t, r in cons:
            w.writerow([t, r, votes[(t, r)], len(models)])
    ntask = 0
    with open(os.path.join(a.out, "consensus_tasks.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["attack_id", "nice_task_id", "role_id", "votes", "direct_votes", "models"])
        for (t, task, r), labs in sorted(tvotes.items()):
            if len(labs) >= a.min_votes:
                w.writerow([t, task, r, len(labs), sum(1 for l in labs if l.startswith("DIR")), len(models)])
                ntask += 1
    print(f"consenso (>= {a.min_votes} votos): {len(cons)} pares tecnica-rol, {ntask} pares tecnica-tarea-rol -> {a.out}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="store_true")
    sp = ap.add_subparsers(dest="cmd")
    r = sp.add_parser("run")
    r.add_argument("--model", required=True, help="proveedor:modelo, p. ej. openai:llama3.1:8b")
    r.add_argument("--out", required=True)
    r.add_argument("--techniques")
    r.add_argument("--years", default="2025,2024")
    r.add_argument("--limit", type=int)
    r.add_argument("--roles", help="all (42 roles), new (los 30 que no estan en los 12 por defecto) o ids separados por comas (por defecto, los 12 de bridge_map)")
    r.add_argument("--role-blocks", type=int, default=0, dest="role_blocks",
                   help="si hay mas de N roles, el paso de roles se hace por bloques de como mucho N (p. ej. 12)")
    r.add_argument("--roles-only", action="store_true", dest="roles_only", help="solo el paso de roles, sin tareas")
    r.add_argument("--workers", type=int, default=1)
    r.add_argument("--passes", type=int, default=1, help="2 = repite con otro orden y exige coincidir")
    r.add_argument("--seed", default="0")
    r.add_argument("--max-roles", type=int, default=7, dest="max_roles")
    r.add_argument("--max-frac", type=float, default=0.5, dest="max_frac")
    r.set_defaults(fn=cmd_run)
    c = sp.add_parser("compare")
    c.add_argument("--tasks", required=True)
    c.add_argument("--pilot", required=True)
    c.set_defaults(fn=cmd_compare)
    q = sp.add_parser("consensus")
    q.add_argument("--dirs", nargs="+", required=True, help="una entrada por modelo; varias carpetas del mismo modelo se unen con +")
    q.add_argument("--min-votes", type=int, default=2, dest="min_votes")
    q.add_argument("--out", required=True)
    q.set_defaults(fn=cmd_consensus)
    a = ap.parse_args()
    if a.version:
        print(VERSION)
        return
    if not a.cmd:
        ap.print_help()
        return
    a.fn(a)


if __name__ == "__main__":
    main()
