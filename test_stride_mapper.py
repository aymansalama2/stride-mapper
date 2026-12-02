import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from stride_mapper import map_threats, to_markdown


class StrideMapperTests(unittest.TestCase):
    def test_cross_zone_flows_add_review_prompts(self):
        model = json.loads((Path(__file__).parent / "model.json").read_text())
        threats = map_threats(model)
        self.assertGreater(len(threats), 10)
        self.assertIn("Order API", to_markdown(threats))
        self.assertTrue(any(item["asset"] == "Customer browser -> Order API" for item in threats))


if __name__ == "__main__":
    unittest.main()
