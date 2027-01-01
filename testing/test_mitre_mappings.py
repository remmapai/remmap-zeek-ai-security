import copy
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("remmap_mitre_checker", ROOT / "mappings" / "check_mitre_mappings.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class TestMitreMappings(unittest.TestCase):
    def test_native_mappings_match_pinned_data(self):
        catalog, errors = checker.check()
        self.assertEqual(errors, [])
        self.assertTrue(catalog["detections"])

    def test_unknown_identifiers_fail(self):
        catalog = checker.load("mitre-mappings.json")
        pinned = checker.load("mitre-pinned.json")
        for framework, unknown in (("atlas", "AML.T9999"), ("attack", "T9999")):
            with self.subTest(framework=framework):
                changed = copy.deepcopy(catalog)
                changed["detections"] = changed["detections"][:1]
                changed["detections"][0]["mitre_" + framework].append({"id": unknown, "name": "Unknown technique"})
                errors = []
                checker.validate_library(changed, pinned, errors, lambda name: name, set())
                self.assertTrue(any(unknown in error and "absent from pinned" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
