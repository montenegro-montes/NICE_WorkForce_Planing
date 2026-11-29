import sys
import unittest
from pathlib import Path


MAPPING_DIR = Path(__file__).resolve().parents[1] / "2-MapThreat"
sys.path.insert(0, str(MAPPING_DIR))

import scenario_tasks  # noqa: E402


class TacticEmbeddingSourceTests(unittest.TestCase):
    def test_official_stix_tactics_override_enisa_context(self):
        text = scenario_tasks.build_tactic_text({
            "tactic_name": "Defense Evasion",
            "tactic": "Defense Evasion",
            "mitre_tactic_names": "Defense Impairment; Persistence",
        })
        self.assertIn("Defense Impairment; Persistence", text)
        self.assertNotIn("Defense Evasion", text)

    def test_missing_stix_tactics_do_not_fall_back_to_enisa(self):
        text = scenario_tasks.build_tactic_text({
            "tactic_name": "Defense Evasion",
            "tactic": "Defense Evasion",
            "mitre_tactic_names": "",
        })
        self.assertEqual(text, "")

    def test_revoked_technique_resolves_through_official_stix_relation(self):
        index, _ = scenario_tasks.load_mitre_attack_json(
            Path(__file__).resolve().parents[1] / "data" /
            "enterprise-attack.json"
        )
        migrated = index["T1562.004"]
        self.assertEqual(migrated["source_attack_id"], "T1562.004")
        self.assertEqual(migrated["resolved_attack_id"], "T1686")
        self.assertEqual(migrated["resolution_status"], "migrated")
        self.assertTrue(migrated["technique_description_official"])


if __name__ == "__main__":
    unittest.main()
