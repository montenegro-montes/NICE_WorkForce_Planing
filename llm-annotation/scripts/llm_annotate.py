#!/usr/bin/env python3
"""Anotación ATT&CK–NICE con varios LLM, fuera de la app del estudio.

No toca Streamlit ni Supabase. Solo usa la biblioteca estándar de Python.

Uso:
  export ANTHROPIC_API_KEY=...   # y/o OPENAI_API_KEY=...
  python3 llm_annotate.py run   --csv attack_nice_candidates.csv --out out/ \
      --model anthropic:claude-sonnet-5-5 --model openai:gpt-5 [--limit 20]
  python3 llm_annotate.py agree --out out/ [--prelabels attack_nice_codex_prelabels.csv]

Cada modelo escribe out/<modelo>.csv con: attack_id, nice_task_id, label, confidence, model.
El script reanuda donde se quedó si se corta, y nunca muestra al modelo las columnas
ocultas del estudio (rank/score de BERT, etiqueta ni justificación de codex).

Proveedores: anthropic:<modelo>, openai:<modelo> (cualquier API compatible con
Chat Completions, cambiando OPENAI_BASE_URL) y mock:<nombre> para probar sin claves.
"""
import argparse
import csv
import hashlib
import itertools
import json
import os
import re
import sys
import time
import urllib.request
import urllib.error
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

LABELS = ("DIRECTLY_RELEVANT", "CONTEXT_DEPENDENT", "NOT_RELEVANT", "UNABLE_TO_ASSESS")
CONF = ("HIGH", "MEDIUM", "LOW")

GUIDANCE = (
    "You are annotating whether a NICE Framework Task is relevant to a MITRE ATT&CK technique.\n"
    "Assess whether the cybersecurity work described by the NICE Task could meaningfully address, "
    "investigate, detect, respond to, or otherwise support the handling of the adversary behavior. "
    "Shared words alone do not establish relevance.\n\n"
    "Labels:\n"
    "- DIRECTLY_RELEVANT: the Task is directly about detecting, analyzing, responding to or mitigating this behavior.\n"
    "- CONTEXT_DEPENDENT: relevant only in some contexts, or indirectly.\n"
    "- NOT_RELEVANT: the Task does not meaningfully address this behavior.\n"
    "- UNABLE_TO_ASSESS: you cannot judge from the text provided.\n\n"
    "Confidence: HIGH, MEDIUM or LOW.\n\n"
    'Answer with JSON only: {"label": "<LABEL>", "confidence": "<CONFIDENCE>"}'
)


def prompt_for(row):
    desc = " ".join(row["attack_description"].split())[:1800]
    return (
        f"ATT&CK technique: {row['attack_id']} {row['attack_name']}\n"
        f"Tactics: {row.get('attack_tactics', '')}\n"
        f"Description: {desc}\n\n"
        f"NICE Task: {row['nice_task_id']}\n"
        f"Task statement: {' '.join(row['nice_task_description'].split())}"
    )


def post(url, headers, body, timeout=90):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def call_anthropic(model, user):
    key = os.environ["ANTHROPIC_API_KEY"]
    out = post(
        os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com") + "/v1/messages",
        {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
        {"model": model, "max_tokens": 100, "temperature": 0,
         "system": GUIDANCE, "messages": [{"role": "user", "content": user}]},
    )
    return out["content"][0]["text"]


def call_openai(model, user):
    key = os.environ["OPENAI_API_KEY"]
    out = post(
        os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1") + "/chat/completions",
        {"Authorization": f"Bearer {key}", "content-type": "application/json"},
        {"model": model,
         "messages": [{"role": "system", "content": GUIDANCE}, {"role": "user", "content": user}]},
    )
    return out["choices"][0]["message"]["content"]


def call_mock(name, user):
    h = int(hashlib.sha256((name + user).encode()).hexdigest(), 16)
    return json.dumps({"label": LABELS[:3][h % 3], "confidence": CONF[(h >> 8) % 3]})


PROVIDERS = {"anthropic": call_anthropic, "openai": call_openai, "mock": call_mock}


def parse(text):
    m = re.search(r"\{.*?\}", text, re.S)
    if not m:
        raise ValueError("sin JSON")
    d = json.loads(m.group(0))
    label, conf = str(d["label"]).upper(), str(d.get("confidence", "")).upper()
    if label not in LABELS or conf not in CONF:
        raise ValueError("valores no válidos")
    return label, conf


def annotate(spec, row):
    provider, model = spec.split(":", 1)
    user = prompt_for(row)
    for attempt in range(5):
        try:
            return parse(PROVIDERS[provider](model, user))
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                sys.exit(f"{spec}: la API rechazó la clave ({e.code}). Revisa la variable de entorno.")
            time.sleep(2 ** attempt)
        except (urllib.error.URLError, ValueError, KeyError, TimeoutError):
            time.sleep(2 ** attempt)
    return "UNABLE_TO_ASSESS", "LOW"


def safe(spec):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", spec)


def read_rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def cmd_run(a):
    rows = read_rows(a.csv)[: a.limit] if a.limit else read_rows(a.csv)
    os.makedirs(a.out, exist_ok=True)
    for spec in a.model:
        path = os.path.join(a.out, safe(spec) + ".csv")
        done = set()
        if os.path.exists(path):
            done = {(r["attack_id"], r["nice_task_id"]) for r in read_rows(path)}
        todo = [r for r in rows if (r["attack_id"], r["nice_task_id"]) not in done]
        print(f"{spec}: {len(todo)} pares por anotar ({len(done)} ya hechos)")
        new = not os.path.exists(path)
        with open(path, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if new:
                w.writerow(["attack_id", "nice_task_id", "label", "confidence", "model"])
            with ThreadPoolExecutor(max_workers=a.workers) as ex:
                for r, (label, conf) in zip(todo, ex.map(lambda r: annotate(spec, r), todo)):
                    w.writerow([r["attack_id"], r["nice_task_id"], label, conf, spec])
                    f.flush()
        print(f"{spec}: escrito {path}")


def kappa(a, b):
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0, po


def alpha_nominal(units):
    """Krippendorff alfa nominal; units = lista de listas de etiquetas por par."""
    units = [u for u in units if len(u) >= 2]
    n = sum(len(u) for u in units)
    if n <= 1:
        return float("nan")
    do = sum(
        sum(1 for x, y in itertools.permutations(u, 2) if x != y) / (len(u) - 1) for u in units
    ) / n
    tot = Counter(x for u in units for x in u)
    de = sum(tot[c] * tot[k] for c in tot for k in tot if c != k) / (n * (n - 1))
    return 1 - do / de if de else 1.0


CODEX_MAP = {"RELEVANT": "DIRECTLY_RELEVANT", "UNCERTAIN": "CONTEXT_DEPENDENT", "NOT_RELEVANT": "NOT_RELEVANT"}


def cmd_agree(a):
    ann = {}
    for fn in sorted(os.listdir(a.out)):
        if fn.endswith(".csv"):
            rows = read_rows(os.path.join(a.out, fn))
            if rows:
                ann[rows[0]["model"]] = {(r["attack_id"], r["nice_task_id"]): r["label"] for r in rows}
    if len(ann) < 1:
        sys.exit("No hay CSV de modelos en " + a.out)
    for m, d in ann.items():
        print(f"{m}: {len(d)} pares, reparto {dict(Counter(d.values()))}")
    names = list(ann)
    common = set.intersection(*(set(d) for d in ann.values()))
    print(f"\nPares comunes a todos los modelos: {len(common)}")
    for x, y in itertools.combinations(names, 2):
        keys = sorted(set(ann[x]) & set(ann[y]))
        if keys:
            k, po = kappa([ann[x][q] for q in keys], [ann[y][q] for q in keys])
            print(f"  {x} vs {y}: acuerdo {po:.2f}, kappa de Cohen {k:.2f} (n={len(keys)})")
    if len(names) > 2 and common:
        al = alpha_nominal([[ann[m][q] for m in names] for q in sorted(common)])
        print(f"  alfa de Krippendorff (nominal, todos): {al:.2f}")
    pre = a.prelabels or a.csv
    if pre:
        codex = {(r["attack_id"], r["nice_task_id"]): CODEX_MAP.get(r["codex_label"]) for r in read_rows(pre)}
        print("\nContra el pre-etiquetado automático (codex_label; correspondencia aproximada):")
        for m, d in ann.items():
            keys = [q for q in sorted(d) if codex.get(q)]
            if keys:
                k, po = kappa([d[q] for q in keys], [codex[q] for q in keys])
                print(f"  {m}: acuerdo {po:.2f}, kappa {k:.2f} (n={len(keys)})")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="cmd", required=True)
    r = s.add_parser("run")
    r.add_argument("--csv", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--model", action="append", required=True)
    r.add_argument("--limit", type=int)
    r.add_argument("--workers", type=int, default=4)
    r.set_defaults(fn=cmd_run)
    g = s.add_parser("agree")
    g.add_argument("--out", required=True)
    g.add_argument("--prelabels", help="attack_nice_codex_prelabels.csv (trae codex_label)")
    g.add_argument("--csv", help=argparse.SUPPRESS)
    g.set_defaults(fn=cmd_agree)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
