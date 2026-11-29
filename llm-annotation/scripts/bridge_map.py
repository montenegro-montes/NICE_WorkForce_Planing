#!/usr/bin/env python3
"""Mapeo ATT&CK -> tareas NICE por la vía "puente" (mitigaciones y detecciones) con un LLM.

Para cada técnica ATT&CK se le da al modelo su descripción, sus mitigaciones y su
estrategia de detección (de enterprise-attack.json). Luego se le presentan las tareas
NICE de los roles defensivos en bloques y decide cuáles cubren de verdad esa técnica.
No usa embeddings. Solo biblioteca estándar. Reanuda si se corta.

Uso (Ollama local):
  OPENAI_BASE_URL=http://localhost:11434/v1 OPENAI_API_KEY=ollama \
  python3 bridge_map.py run --model openai:qwen2.5:7b --out bridge_out/ \
      [--techniques T1112,T1055] [--years 2025,2024] [--limit 5]
  python3 bridge_map.py compare --out bridge_out/

Salida: bridge_out/<modelo>.csv con attack_id, nice_task_id, label, model
(label = DIRECTLY_RELEVANT o CONTEXT_DEPENDENT; lo no elegido no se escribe),
y bridge_out/<modelo>.done con los bloques ya procesados.
"""
import argparse
import csv
import itertools
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

VERSION = "bridge_map v7 (2026-11-26): tareas numeradas 1..N (el modelo devolvía números sueltos), BRIDGE_DEBUG=1: prompt menos estricto (elige las 1-5 mejores por bloque), descarta >30%"
HERE = os.path.dirname(os.path.abspath(__file__))
def _find_root(marker):
    """Walk up from this file until a folder containing `marker` is found (works from scripts/ or a flat copy)."""
    d = HERE
    for _ in range(5):
        if os.path.exists(os.path.join(d, marker)):
            return d
        d = os.path.dirname(d)
    return os.path.join(HERE, "..")
_ROOT = _find_root(os.path.join("data", "v2-2-0_nf_components.json"))
DATA = os.path.join(_ROOT, "data")
SCEN = os.path.join(_ROOT, "scenario", "data")
NICE_JSON = os.path.join(DATA, "v2-2-0_nf_components.json")
ATTACK_JSON = os.path.join(SCEN, "enterprise-attack.json")
DEFAULT_ROLES = ["PD-WRL-00%d" % i for i in range(1, 8)] + ["IN-WRL-001", "IN-WRL-002",
                                                             "IO-WRL-004", "IO-WRL-005", "IO-WRL-006"]

SYSTEM = (
    "You map MITRE ATT&CK techniques to NICE Framework tasks.\n"
    "Given a technique (with its official mitigations and detection strategy) and a numbered list "
    "of NICE tasks, select the tasks a defender would actually perform to detect, investigate, "
    "respond to, recover from or mitigate THIS technique. Shared words alone are not enough; "
    "generic management, privacy or procurement tasks do not count.\n"
    "- \"direct\": the task is specifically about this kind of behavior, its artifacts, or its "
    "mitigations/detections.\n"
    "- \"context\": the task helps only in some contexts or indirectly.\n"
    "Select the best matches: in a list of 40 tasks usually 1-5 are direct and 2-8 are context. "
    "Choose the closest tasks even if the match is not perfect; leave out only tasks clearly unrelated "
    "(returning more than a third of the list is wrong). Answer with JSON only: "
    '{"direct": [ids], "context": [ids]} using the task NUMBERS from the list, e.g. {"direct": [3, 17], "context": [5]} (empty lists are fine).'
)


def load_attack():
    d = json.load(open(ATTACK_JSON, encoding="utf-8"))
    objs = {o["id"]: o for o in d["objects"]}
    tech = {}
    for o in objs.values():
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            for r in o.get("external_references", []):
                if r.get("source_name") == "mitre-attack":
                    tech[r["external_id"]] = o
    mit = defaultdict(set)
    det = defaultdict(set)
    for o in objs.values():
        if o.get("type") == "relationship" and not o.get("revoked"):
            s, t = objs.get(o["source_ref"], {}), o["target_ref"]
            if o["relationship_type"] == "mitigates":
                mit[t].add(s.get("name", ""))
            elif o["relationship_type"] == "detects":
                det[t].add(s.get("name", ""))
    return tech, mit, det


def technique_info(tid, tech, mit, det):
    t = tech[tid]
    mids, dets = set(mit[t["id"]]), set(det[t["id"]])
    if "." in tid:  # subtécnica: añade lo de la técnica padre
        p = tech.get(tid.split(".")[0])
        if p:
            mids |= mit[p["id"]]
            dets |= det[p["id"]]
    desc = " ".join(t.get("description", "").split())[:1200]
    return (
        f"ATT&CK technique: {tid} {t['name']}\n"
        f"Tactics: {', '.join(k['phase_name'] for k in t.get('kill_chain_phases', []))}\n"
        f"Description: {desc}\n"
        f"Official mitigations: {', '.join(sorted(mids)) or 'none listed'}\n"
        f"Official detection strategy: {', '.join(sorted(dets)) or 'none listed'}"
    )


def load_pool(roles):
    d = json.load(open(NICE_JSON, encoding="utf-8"))
    el = {e["element_identifier"]: e for e in d["elements"]}
    pool = set()
    for r in d["relationships"]:
        if r["source_element_identifier"] in roles and r["dest_element_identifier"] in el \
                and el[r["dest_element_identifier"]]["element_type"] == "task":
            pool.add(r["dest_element_identifier"])
    return [(t, " ".join(el[t]["text"].split())) for t in sorted(pool)]


def chunks(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def post(url, headers, body, timeout=900):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def call_openai(model, system, user):
    key = os.environ["OPENAI_API_KEY"]
    out = post(
        os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1") + "/chat/completions",
        {"Authorization": f"Bearer {key}", "content-type": "application/json"},
        {"model": model, "temperature": 0, "max_tokens": 400, "response_format": {"type": "json_object"},
         "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]},
    )
    return out["choices"][0]["message"]["content"]


def call_anthropic(model, system, user):
    key = os.environ["ANTHROPIC_API_KEY"]
    out = post(
        os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com") + "/v1/messages",
        {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
        {"model": model, "max_tokens": 400, "temperature": 0, "system": system,
         "messages": [{"role": "user", "content": user}]},
    )
    return out["content"][0]["text"]


def call_mock(name, system, user):
    ids = re.findall(r"^(T\d{4}) ", user, re.M)
    return json.dumps({"direct": ids[:1], "context": ids[1:3]})


PROVIDERS = {"openai": call_openai, "anthropic": call_anthropic, "mock": call_mock}


def parse(text, valid):
    """Lee {"direct": [...], "context": [...]}. Si el JSON no es válido (p. ej. ids sin comillas,
    frecuente en modelos pequeños), extrae los ids con una expresión regular."""
    direct = context = None
    m = re.search(r"\{.*\}", text, re.S)
    if m:
        try:
            d = json.loads(m.group(0))
            direct = [re.sub(r"\D", "", str(x)) for x in d.get("direct", [])]
            context = [re.sub(r"\D", "", str(x)) for x in d.get("context", [])]
        except (ValueError, AttributeError, TypeError):
            direct = context = None
    if direct is None:
        low = text.lower()
        i, j = low.find("direct"), low.find("context")
        if i < 0 and j < 0:
            raise ValueError("sin direct/context")
        idre = re.compile(r"\d+")
        if i >= 0 and j >= 0:
            if i < j:
                direct, context = idre.findall(text[i:j]), idre.findall(text[j:])
            else:
                context, direct = idre.findall(text[j:i]), idre.findall(text[i:])
        elif i >= 0:
            direct, context = idre.findall(text[i:]), []
        else:
            direct, context = [], idre.findall(text[j:])
    direct = [x for x in dict.fromkeys(direct) if x in valid]
    context = [x for x in dict.fromkeys(context) if x in valid and x not in direct]
    return direct, context


def judge(spec, info, block):
    provider, model = spec.split(":", 1)
    listing = "\n".join(f"{i}. {txt}" for i, (t, txt) in enumerate(block, 1))
    user = f"{info}\n\nNICE tasks (numbered):\n{listing}"
    valid = {str(i) for i in range(1, len(block) + 1)}
    num2id = {str(i): t for i, (t, _) in enumerate(block, 1)}
    for attempt in range(4):
        try:
            raw = PROVIDERS[provider](model, SYSTEM, user)
            if os.environ.get("BRIDGE_DEBUG"):
                print("  [RAW] " + repr(raw[:400]) + " | ejemplo ids: " + ",".join(sorted(valid)[:3]), file=sys.stderr, flush=True)
            d_, c_ = parse(raw, valid)
            return [num2id[x] for x in d_], [num2id[x] for x in c_]
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf-8", "replace")[:200]
            except Exception:
                pass
            if e.code in (401, 403):
                sys.exit(f"{spec}: la API rechazó la clave ({e.code}).")
            if e.code == 404:
                sys.exit(f"{spec}: modelo no encontrado en Ollama ({body}). Haz 'ollama pull {model}' y relanza.")
            print(f"  aviso: {spec} HTTP {e.code}: {body}", file=sys.stderr, flush=True)
            time.sleep(2 ** attempt)
        except (urllib.error.URLError, ValueError, KeyError, TimeoutError, json.JSONDecodeError) as e:
            print(f"  aviso: {spec} intento {attempt + 1}/4 falló: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            time.sleep(2 ** attempt)
    return None  # fallo: no se marca como hecho


def safe(spec):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", spec)


def scenario_techniques(years):
    out = []
    for y in years:
        p = os.path.join(SCEN, f"enisa_attack_mapping_{y}.csv")
        for r in csv.DictReader(open(p, encoding="utf-8-sig")):
            if r["technique_id"] not in out:
                out.append(r["technique_id"])
    return out


def cmd_run(a):
    print(f"[{VERSION}]", flush=True)
    tech, mit, det = load_attack()
    techs = a.techniques.split(",") if a.techniques else scenario_techniques(a.years.split(","))
    techs = [t for t in techs if t in tech]
    if a.limit:
        techs = techs[: a.limit]
    pool = load_pool(set(a.roles.split(",")))
    blocks = list(chunks(pool, a.block))
    print(f"{len(techs)} técnicas, {len(pool)} tareas en {len(blocks)} bloques cada una")
    os.makedirs(a.out, exist_ok=True)
    for spec in a.model:
        base = os.path.join(a.out, safe(spec))
        done = set(open(base + ".done").read().split()) if os.path.exists(base + ".done") else set()
        jobs = [(t, i) for t in techs for i in range(len(blocks)) if f"{t}#{i}" not in done]
        print(f"{spec}: {len(jobs)} llamadas por hacer ({len(done)} ya hechas)")
        new = not os.path.exists(base + ".csv")
        infos = {}
        with open(base + ".csv", "a", newline="", encoding="utf-8") as f, open(base + ".done", "a") as g:
            w = csv.writer(f)
            if new:
                w.writerow(["attack_id", "nice_task_id", "label", "model"])
            def work(job):
                t, i = job
                if t not in infos:
                    infos[t] = technique_info(t, tech, mit, det)
                return judge(spec, infos[t], blocks[i])
            with ThreadPoolExecutor(max_workers=a.workers) as ex:
                for (t, i), res in zip(jobs, ex.map(work, jobs)):
                    if res is None:
                        continue
                    if len(blocks[i]) >= 20 and len(res[0]) + len(res[1]) > a.max_frac * len(blocks[i]):
                        print(f"  {t} bloque {i + 1}/{len(blocks)}: DESCARTADO ({len(res[0])} directas + "
                              f"{len(res[1])} contexto: eligió demasiadas, respuesta poco fiable)", flush=True)
                        with open(base + ".discarded", "a") as dd:
                            dd.write(f"{t}#{i}\n")
                        res = ([], [])
                    for x in res[0]:
                        w.writerow([t, x, "DIRECTLY_RELEVANT", spec])
                    for x in res[1]:
                        w.writerow([t, x, "CONTEXT_DEPENDENT", spec])
                    f.flush()
                    g.write(f"{t}#{i}\n")
                    g.flush()
                    print(f"  {t} bloque {i + 1}/{len(blocks)}: {len(res[0])} directas, {len(res[1])} contexto", flush=True)
        print(f"{spec}: escrito {base}.csv")


def cmd_compare(a):
    sets = {}
    for fn in sorted(os.listdir(a.out)):
        if fn.endswith(".csv"):
            rows = list(csv.DictReader(open(os.path.join(a.out, fn), encoding="utf-8")))
            if rows:
                rel = {(r["attack_id"], r["nice_task_id"]) for r in rows}
                dr = {(r["attack_id"], r["nice_task_id"]) for r in rows if r["label"] == "DIRECTLY_RELEVANT"}
                sets[rows[0]["model"]] = (rel, dr)
    for m, (rel, dr) in sets.items():
        techs = {k[0] for k in rel}
        print(f"{m}: {len(techs)} técnicas, {len(rel)} pares relevantes ({len(dr)} directos), "
              f"{len(rel)/max(1,len(techs)):.1f} por técnica")
    for x, y in itertools.combinations(sets, 2):
        a_, b_ = sets[x][0], sets[y][0]
        j = len(a_ & b_) / max(1, len(a_ | b_))
        print(f"  {x} vs {y}: Jaccard {j:.2f} (comunes {len(a_ & b_)}); directos comunes "
              f"{len(sets[x][1] & sets[y][1])}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=VERSION)
    s = p.add_subparsers(dest="cmd", required=True)
    r = s.add_parser("run")
    r.add_argument("--model", action="append", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--techniques")
    r.add_argument("--years", default="2025,2024")
    r.add_argument("--limit", type=int)
    r.add_argument("--roles", default=",".join(DEFAULT_ROLES))
    r.add_argument("--block", type=int, default=40)
    r.add_argument("--workers", type=int, default=1)
    r.add_argument("--max-frac", type=float, default=0.3, dest="max_frac",
                   help="descarta un bloque si el modelo elige más de esta fracción de sus tareas")
    r.set_defaults(fn=cmd_run)
    c = s.add_parser("compare")
    c.add_argument("--out", required=True)
    c.set_defaults(fn=cmd_compare)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
