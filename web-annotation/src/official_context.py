"""Optional display context from local official catalogs, independent of study data.

Only direct catalog relationships are used. No sampling metadata, model output,
participant information, or votes enter this projection.
"""
from collections import defaultdict
import json
from pathlib import Path
import re

from .data_loader import DEFAULT_ATTACK, DEFAULT_NICE

ATTACK_FIELDS = (
    "attack_tactic", "attack_platforms", "attack_data_sources", "attack_detection",
    "attack_mitigations", "attack_procedure_examples", "attack_source_url",
)
NICE_FIELDS = (
    "nice_task_statement", "nice_work_roles", "nice_knowledge_statements",
    "nice_skill_statements", "nice_framework_version", "nice_official_source", "nice_source_url",
)


def _read(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def _strings(value):
    if isinstance(value, str):
        return [value] if value.strip() else []
    return [v for v in value if isinstance(v, str) and v.strip()] if isinstance(value, list) else []


def _records(value):
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _unique(values):
    return list(dict.fromkeys(v for v in values if v))


def _active(obj):
    return isinstance(obj, dict) and not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def attack_url(identifier):
    if re.fullmatch(r"T\d{4}(?:\.\d{3})?", _text(identifier)):
        return f"https://attack.mitre.org/techniques/{identifier.replace('.', '/')}/"
    return ""


def nice_url(identifier):
    if re.fullmatch(r"T\d+", _text(identifier)):
        return f"https://niccs.cisa.gov/tools/nice-framework/task/{identifier.lower()}"
    return ""


def _attack_context(document):
    objects = {o["id"]: o for o in _records(document.get("objects"))
               if isinstance(o, dict) and isinstance(o.get("id"), str)}
    incoming = defaultdict(list)
    for obj in objects.values():
        if obj.get("type") == "relationship" and _active(obj):
            incoming[obj.get("target_ref")].append(obj)
    result = {}
    for obj in objects.values():
        if obj.get("type") != "attack-pattern":
            continue
        identifiers = [r.get("external_id") for r in _records(obj.get("external_references"))
                       if isinstance(r, dict) and r.get("source_name") == "mitre-attack"]
        for identifier in identifiers:
            if not isinstance(identifier, str) or not attack_url(identifier):
                continue
            sources = _strings(obj.get("x_mitre_data_sources"))
            detection = _strings(obj.get("x_mitre_detection"))
            mitigations, procedures = [], []
            for rel in incoming[obj["id"]]:
                source = objects.get(rel.get("source_ref"), {})
                if not source or not _active(source):
                    continue
                kind = rel.get("relationship_type")
                name = _text(source.get("name"))
                description = _text(rel.get("description"))
                if kind == "mitigates" and source.get("type") == "course-of-action":
                    description = description or _text(source.get("description"))
                    mitigations.append("\n\n".join(filter(None, (name, description))))
                elif kind == "uses" and source.get("type") in ("malware", "tool", "intrusion-set", "campaign"):
                    if description:
                        procedures.append("\n\n".join(filter(None, (name, description))))
                elif kind == "detects":
                    if source.get("type") == "x-mitre-data-component":
                        parent = objects.get(source.get("x_mitre_data_source_ref"), {})
                        sources.append(" — ".join(filter(None, (_text(parent.get("name")), name))))
                    elif source.get("type") == "x-mitre-detection-strategy":
                        detection.extend(filter(None, (name, _text(source.get("description")), description)))
                        for ref in _strings(source.get("x_mitre_analytic_refs")):
                            analytic = objects.get(ref, {})
                            if not _active(analytic):
                                continue
                            guidance = _text(analytic.get("description"))
                            if guidance:
                                detection.append("\n\n".join(filter(None, (_text(analytic.get("name")), guidance))))
                            for log in _records(analytic.get("x_mitre_log_source_references")):
                                if not isinstance(log, dict):
                                    continue
                                component = objects.get(log.get("x_mitre_data_component_ref"), {})
                                source_name = " — ".join(filter(None, (_text(component.get("name")), _text(log.get("name")), _text(log.get("channel")))))
                                sources.append(source_name)
            result[identifier] = {
                "attack_tactic": "; ".join(_unique([
                    phase["phase_name"].replace("-", " ").title()
                    for phase in _records(obj.get("kill_chain_phases"))
                    if isinstance(phase, dict) and phase.get("kill_chain_name") == "mitre-attack"
                    and isinstance(phase.get("phase_name"), str)
                ])),
                "attack_platforms": _strings(obj.get("x_mitre_platforms")),
                "attack_data_sources": _unique(sources),
                "attack_detection": _unique(detection),
                "attack_mitigations": _unique(mitigations),
                "attack_procedure_examples": _unique(procedures),
                "attack_source_url": attack_url(identifier),
            }
            # Core descriptions remain the complete, unmodified official text.
            for field, key in (("attack_name", "name"), ("attack_description", "description")):
                if isinstance(obj.get(key), str) and obj[key]:
                    result[identifier][field] = obj[key]
    return result


def _nice_context(document):
    elements = {e["element_identifier"]: e for e in _records(document.get("elements"))
                if isinstance(e, dict) and isinstance(e.get("element_identifier"), str)}
    documents = {d["doc_identifier"]: d for d in _records(document.get("documents"))
                 if isinstance(d, dict) and isinstance(d.get("doc_identifier"), str)}
    neighbors = defaultdict(set)
    for rel in _records(document.get("relationships")):
        if not isinstance(rel, dict) or rel.get("relationship_identifier") != "projection":
            continue
        source, target = rel.get("source_element_identifier"), rel.get("dest_element_identifier")
        if source in elements and target in elements:
            neighbors[source].add(target)
            neighbors[target].add(source)
    result = {}
    for identifier, task in elements.items():
        if task.get("element_type") != "task":
            continue
        doc = documents.get(task.get("doc_identifier"), {})
        context = {field: [] for field in ("nice_work_roles", "nice_knowledge_statements", "nice_skill_statements")}
        fields = {"work_role": "nice_work_roles", "knowledge": "nice_knowledge_statements", "skill": "nice_skill_statements"}
        # Do not infer Task-to-Knowledge/Skill links through a shared Work Role.
        for related in sorted(neighbors[identifier]):
            element = elements[related]
            field = fields.get(element.get("element_type"))
            if field:
                statement = _text(element.get("title")) if field == "nice_work_roles" else _text(element.get("text"))
                statement = statement or _text(element.get("text")) or _text(element.get("title"))
                context[field].append(f"{related} — {statement}" if statement else related)
        context.update(nice_task_statement=_text(task.get("text")) or _text(task.get("title")),
                       nice_framework_version=_text(doc.get("version")),
                       nice_official_source=_text(doc.get("website")), nice_source_url=nice_url(identifier))
        result[identifier] = context
    return result


def load_official_context(nice_path=DEFAULT_NICE, attack_path=DEFAULT_ATTACK):
    """Load optional catalog context without changing dataset hashes or pair records."""
    return {"attack": _attack_context(_read(attack_path)), "nice": _nice_context(_read(nice_path))}


def pair_context(pair, catalogs):
    """Project catalog-only display metadata; never trust optional CSV/model fields."""
    context = {field: "" for field in ATTACK_FIELDS + NICE_FIELDS}
    attack_id, task_id = pair.get("attack_id", ""), pair.get("nice_task_id", "")
    context.update(attack_source_url=attack_url(attack_id), nice_source_url=nice_url(task_id))
    context.update(catalogs.get("attack", {}).get(attack_id, {}))
    context.update(catalogs.get("nice", {}).get(task_id, {}))
    return context
