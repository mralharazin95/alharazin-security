"""WP-S2 (0.6.0) R17 review: two defects found while preparing the human review package. No network, no Docker, dummy key and prices.
1. The shipped Option A policy put `state_file` inside `limits`, where load_policy refuses it: the example could not start, and the only way to
   start it (dropping the key) lost budget persistence across a proxy restart. `state_file` belongs at the top level.
2. body_policy allowed an image or document nested inside a `tool_result` block, although it claims only text-like content is allowed."""
import json, os, sys, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "r17"))
import egress_proxy as EP  # noqa: E402

POL = os.path.join(ROOT, "r17", "policy.optionA.example.json")
MODEL = "claude-sonnet-5-5"


def _write(d, t):
    p = os.path.join(t, "p.json")
    with open(p, "w") as fh:
        json.dump(d, fh)
    return p


class OptionAStateFile(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        sec = os.path.join(self.t, "k")
        with open(sec, "w") as fh:
            fh.write("dummy")
        with open(POL) as fh:
            self.d = json.load(fh)
        self.d["upstreams"]["provider"]["secret_file"] = sec

    def test_shipped_example_keeps_the_state_file_and_loads(self):
        self.assertIn("state_file", self.d)                              # top level, not inside limits
        self.assertNotIn("state_file", self.d["limits"])
        self.d["state_file"] = os.path.join(self.t, "state.json")         # only the location changes, the key is kept
        _ups, lim = EP.load_policy(_write(self.d, self.t))
        self.assertEqual(lim["state_file"], self.d["state_file"])
        b = EP.Budget(lim); r = b.reserve(10, 100, tokens=50, usd=0.001, invocation=True); b.settle(r, 10, 20, 50, 0.001)
        self.assertEqual(EP.Budget(lim).tokens, 50)                       # persisted across a restart

    def test_state_file_inside_limits_is_still_refused(self):
        self.d["limits"]["state_file"] = os.path.join(self.t, "state.json")
        with self.assertRaises(ValueError):
            EP.load_policy(_write(self.d, self.t))


class NestedToolResultContent(unittest.TestCase):
    def doc(self, content):
        return {"model": MODEL, "max_tokens": 10, "messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": content}]}]}

    def test_text_tool_results_are_allowed(self):
        for c in ("plain", [{"type": "text", "text": "ok"}], None):
            d = self.doc(c)
            if c is None:
                del d["messages"][0]["content"][0]["content"]
            self.assertIsNone(EP.body_policy("anthropic", d), c)

    def test_image_or_document_inside_a_tool_result_is_refused(self):
        for inner in ({"type": "image", "source": {"type": "url", "url": "http://x"}}, {"type": "document", "source": {}}, "bare string"):
            self.assertIsNotNone(EP.body_policy("anthropic", self.doc([{"type": "text", "text": "a"}, inner])), inner)
        self.assertIsNotNone(EP.body_policy("anthropic", self.doc({"type": "image"})))


if __name__ == "__main__":
    unittest.main()
