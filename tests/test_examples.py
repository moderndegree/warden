"""The shipped examples stay valid: the n8n workflow imports, and the integrations page links resolve."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Examples(unittest.TestCase):
    def test_n8n_workflow(self):
        wf = json.loads((ROOT / "examples" / "n8n" / "warden-guard.json").read_text())
        names = {n["name"] for n in wf["nodes"]}
        for src, out in wf["connections"].items():
            self.assertIn(src, names)
            for branch in out["main"]:
                for link in branch:
                    self.assertIn(link["node"], names)
        http = next(n for n in wf["nodes"] if n["type"] == "n8n-nodes-base.httpRequest")
        self.assertTrue(http["parameters"]["url"].endswith("/v1/check"))
        self.assertEqual(http["parameters"]["genericAuthType"], "httpHeaderAuth")
        self.assertNotIn("credentials", http)                     # no secret or credential id shipped

    def test_integration_doc_links(self):
        doc = ROOT / "docs" / "integrations.md"
        for target in re.findall(r"\]\((\.\./[^)#]+|[a-z][^):#]+\.md)\)", doc.read_text()):
            self.assertTrue((doc.parent / target).resolve().exists(), target)
