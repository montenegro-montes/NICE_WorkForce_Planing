"""Official context and the blinded participant display contract."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from src.data_loader import DEFAULT_ATTACK, DEFAULT_NICE, load_dataset, public_pair
from src.official_context import load_official_context, pair_context


@pytest.fixture(scope="module")
def catalogs():
    return load_official_context()


@pytest.fixture(scope="module")
def example():
    return next(p for p in load_dataset()["pairs"]
                if p["attack_id"] == "T1217" and p["nice_task_id"] == "T2055")


def test_required_pair_uses_complete_official_text_and_direct_role(catalogs, example):
    context = pair_context(example, catalogs)
    stix = json.loads(DEFAULT_ATTACK.read_text())["objects"]
    official = next(o for o in stix if o.get("type") == "attack-pattern"
                    and any(r.get("external_id") == "T1217" for r in o.get("external_references", [])))
    assert context["attack_name"] == "Browser Information Discovery"
    assert context["attack_description"] == official["description"]
    assert context["attack_tactic"] == "Discovery"
    assert context["attack_platforms"] == ["Linux", "macOS", "Windows"]
    assert context["attack_source_url"] == "https://attack.mitre.org/techniques/T1217/"
    assert context["nice_task_statement"] == "Collect physical evidence of cyber intrusion incidents, investigations, and operations"
    assert context["nice_work_roles"] == ["IN-WRL-001 — Cybercrime Investigation"]
    assert context["nice_framework_version"] == "2.2.0"
    assert context["nice_source_url"] == "https://niccs.cisa.gov/tools/nice-framework/task/t2055"
    assert context["nice_knowledge_statements"] == []
    assert context["nice_skill_statements"] == []
    assert any("browser artifact locations" in s for s in context["attack_detection"])
    assert context["attack_data_sources"]
    assert len(context["attack_procedure_examples"]) > 0
    assert context["attack_mitigations"] == []


def test_absent_or_invalid_optional_catalogs_are_safe(tmp_path):
    assert load_official_context(tmp_path / "missing.json", tmp_path / "missing.json") == {"attack": {}, "nice": {}}
    broken = tmp_path / "broken.json"
    broken.write_text("not json")
    assert load_official_context(broken, broken) == {"attack": {}, "nice": {}}
    broken.write_text(json.dumps({"elements": None, "relationships": None, "documents": None, "objects": None}))
    assert load_official_context(broken, broken) == {"attack": {}, "nice": {}}


def test_missing_metadata_and_no_indirect_nice_inference(tmp_path):
    nice = tmp_path / "nice.json"
    nice.write_text(json.dumps({"elements": [
        {"element_identifier": "T1", "element_type": "task", "text": "Official Task"},
        {"element_identifier": "R1", "element_type": "work_role", "title": "Official Role"},
        {"element_identifier": "K1", "element_type": "knowledge", "text": "Role knowledge"},
        {"element_identifier": "K2", "element_type": "knowledge", "text": "Direct task knowledge"},
        {"element_identifier": "S1", "element_type": "skill", "text": "Direct task skill"},
    ], "relationships": [
        {"relationship_identifier": "projection", "source_element_identifier": source, "dest_element_identifier": target}
        for source, target in [("R1", "T1"), ("R1", "K1"), ("T1", "K2"), ("S1", "T1")]
    ]}))
    attack = tmp_path / "attack.json"
    attack.write_text(json.dumps({"objects": [{"id": "attack-pattern--test", "type": "attack-pattern",
        "external_references": [{"source_name": "mitre-attack", "external_id": "T1000.001"}],
        "kill_chain_phases": None, "x_mitre_platforms": None}]}))
    context = pair_context({"attack_id": "T1000.001", "nice_task_id": "T1"}, load_official_context(nice, attack))
    assert context["nice_work_roles"] == ["R1 — Official Role"]
    assert context["nice_knowledge_statements"] == ["K2 — Direct task knowledge"]
    assert context["nice_skill_statements"] == ["S1 — Direct task skill"]
    assert context["nice_framework_version"] == ""
    assert context["attack_platforms"] == []
    assert context["attack_source_url"] == "https://attack.mitre.org/techniques/T1000/001/"


def test_official_metadata_cannot_be_replaced_by_model_fields(example, catalogs):
    injected = {**example, "nice_work_roles": ["MODEL_INFERENCE"], "attack_detection": "MODEL_INFERENCE",
                "nice_framework_version": "MODEL_INFERENCE", "vote_count": 900}
    display = {**public_pair(injected), **pair_context(injected, catalogs)}
    assert "MODEL_INFERENCE" not in str(display)
    assert not {"prelabel", "candidate_rank", "similarity", "vote_count", "control_label"} & display.keys()


def test_required_pair_rendering_and_full_width_question(example):
    source = '''
from src.ui import render_pair
from src.data_loader import load_dataset
study = load_dataset()
pair = next(p for p in study['pairs'] if p['attack_id'] == 'T1217' and p['nice_task_id'] == 'T2055')
render_pair(pair, study['tasks'])
'''
    at = AppTest.from_string(source, default_timeout=30).run()
    assert not at.exception
    text = "\n".join(str(element.proto) for element in at._tree if hasattr(element, "proto"))
    for expected in ("Browser Information Discovery", "Cybercrime Investigation", "Review guidance",
                     "Shared words alone do not establish relevance.", "Not available"):
        assert expected in text
    assert [x.label for x in at.expander] == ["More ATT&CK context", "More NICE Task context"]
    assert at.radio[0].options == ["Directly relevant", "Context-dependent or indirectly relevant", "Not relevant", "Unable to assess / Skip"]
    columns = at.columns
    assert len(columns) == 2
    assert not columns[0].radio and not columns[1].radio
    assert not columns[0].info and not columns[1].info
    for hidden in ("AI_RELEVANT", "AI_UNCERTAIN", "candidate_rank", "similarity", "codex_label", "basel/ATTACK-BERT"):
        assert hidden not in text


def test_pair_without_optional_metadata_renders():
    at = AppTest.from_string('''
from src.ui import render_pair
render_pair({'pair_id': 'missing-metadata', 'attack_id': 'T9999', 'attack_name': 'Technique without context',
             'attack_description': 'Official description', 'nice_task_id': 'T9999',
             'nice_task_description': 'Task without context'}, {'T9999': 'Task without context'})
''', default_timeout=30).run()
    assert not at.exception
    assert sum(x.value == "Not available" for x in at.markdown) >= 10
    assert len(at.radio) == 2
