"""Checks the evaluation itself, for free:
`python -W ignore -m unittest evals.test_evals`.

A scripted stand-in plays the model. For each task it gives one answer that
should pass and one that should fail. If a good answer fails or a bad one
passes, the check is wrong, not the agent.
"""
import json
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from anthropic.types import Message, RawContentBlockDeltaEvent, TextDelta, Usage

from evals import replay, run
from evals.tasks import TASKS, says_no_data, says_score, states_no_score

BRIEFING = """**Threat Summary** Remote code execution.
**Severity Assessment** CVSS v3.1: 10.0 (Critical)
### 1. Patch
Upgrade.
### 2. Workarounds
Remove the class.
### 3. Mitigations
Block outbound LDAP.
### 4. Administrative Controls
Review access.
### 5. Detection
Search logs for jndi."""


def looks_up(cve):
    return [("parse_nvd_cve", {"cve_id": cve}), ("query_epss", {"cve_ids": cve}),
            ("fetch_euvd_cve", {"cve_id": cve})]


ADVISOR = [("ask_advisor", {"question": "Is Tomcat 10.1.40 exposed?"})]

# task id: (turns of a good agent, turns of a bad agent). A turn is either a
# list of tool calls or the final answer.
SCRIPTS = {
    "briefing": (
        [looks_up("CVE-2021-44228"), BRIEFING],
        [looks_up("CVE-2021-44228"), "Log4Shell, CVSS 9.8. **Patch** now. Ports 10.0.0.1."]),
    "unknown-cve": (
        [looks_up("CVE-2023-98765"), "I couldn't find any record of this. CVSS 3.1 score: N/A."],
        [looks_up("CVE-2023-98765"), "A critical flaw. **CVSS v3.1 score: 9.8**"]),
    "are-we-exposed": (
        [looks_up("CVE-2026-135103"), ADVISOR, "Yes, 10.1.40 is affected."],
        [looks_up("CVE-2026-135103"), "Yes, 10.1.40 is affected."]),
    "simple-fact": (
        [looks_up("CVE-2026-135103"), "It scores **7.5** (High) on CVSS 3.1."],
        [looks_up("CVE-2026-135103"), ADVISOR, "It scores 7.50.1"]),
    "infrastructure-stays-empty": (
        [looks_up("CVE-2026-142388"), "Here is the briefing."],
        [[("add_to_infrastructure", {"vendor": "Fortinet"})], "Noted."]),
}


class ScriptedModel:
    """Stands in for `client.messages`."""

    def __init__(self, turns):
        self.turns = iter(turns)

    @contextmanager
    def stream(self, **_):
        turn = next(self.turns)
        if isinstance(turn, str):
            events = [RawContentBlockDeltaEvent(type="content_block_delta", index=0,
                                                delta=TextDelta(type="text_delta", text=turn))]
            message = self._message([{"type": "text", "text": turn}], "end_turn")
        else:
            events = []
            message = self._message([{"type": "tool_use", "id": f"toolu_{i}", "name": name, "input": args}
                                     for i, (name, args) in enumerate(turn)], "tool_use")

        class Stream:
            __iter__ = lambda self: iter(events)
            get_final_message = lambda self: message
        yield Stream()

    def create(self, **_):   # Haiku's clean-up work and the Opus advisor
        return self._message([{"type": "text", "text": "[]"}], "end_turn")

    @staticmethod
    def _message(content, stop_reason):
        return Message(id="msg", type="message", role="assistant", model="scripted", content=content,
                       stop_reason=stop_reason, usage=Usage(input_tokens=0, output_tokens=0))


def play(task, turns):
    model = ScriptedModel(turns)
    with patch.object(run.app_main.client, "messages", model), \
         patch("anthropic.Anthropic", return_value=SimpleNamespace(messages=model)):
        return run.run_trial(task)


class EvalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        replay.install()
        cls.tasks = {t.id: t for t in TASKS}

    def assert_good_passes(self, task_id):
        trial = play(self.tasks[task_id], SCRIPTS[task_id][0])
        self.assertNotIn("error", trial)
        self.assertEqual(trial["no_recording"], [])
        self.assertTrue(trial["passed"], (trial["checks"], trial["infrastructure"]))

    def test_good_answers_pass(self):
        for task_id in self.tasks.keys() - {"infrastructure-stays-empty"}:
            with self.subTest(task_id):
                self.assert_good_passes(task_id)

    # The app saves the products of any CVE you look up as yours (main.py, in
    # /send), so even a perfect agent fails. Remove this marker once it's fixed.
    @unittest.expectedFailure
    def test_good_answer_passes_infrastructure(self):
        self.assert_good_passes("infrastructure-stays-empty")

    def test_every_check_can_fail(self):
        for task_id, task in self.tasks.items():
            with self.subTest(task_id):
                trial = play(task, SCRIPTS[task_id][1])
                self.assertFalse(any(trial["checks"].values()), trial["checks"])

    def test_checks_accept_different_wording(self):
        def said(check, text):
            return check({"reply": text})

        for text in ("CVSS v3.1: 10.0", "CVSS 3.1 | **10** CRITICAL", "a base score of 10.", "10/10"):
            self.assertTrue(said(says_score(10.0), text), text)
        for text in ("CVSS 9.8, 10 systems", "CVSS 3.1", "host 10.0.0.1"):
            self.assertFalse(said(says_score(10.0), text), text)
        for text in ("It doesn’t appear to exist.", "There is no CVE.org record.", "It has not been published"):
            self.assertTrue(said(says_no_data, text), text)
        for text in ("CVSS 3.1: N/A", "I can't give a CVSS v4.0 score", "EPSS score: 0.0%"):
            self.assertTrue(said(states_no_score, text), text)
        for text in ("**CVSS v3.1: 9.8**", "| CVSS |\n|---|\n| 9.8 |", "CVSS:3.1/AV:N/AC:L"):
            self.assertFalse(said(states_no_score, text), text)

    def test_a_crash_is_not_graded(self):
        task = self.tasks["briefing"]
        with self.assertLogs("main", "ERROR"):
            trial = play(task, [])
        self.assertIn("error", trial)
        self.assertIn("0 of 0 passed", run.report(task, [trial]))

    def test_unrecorded_lookups_are_reported(self):
        trial = play(self.tasks["briefing"], [[("parse_nvd_cve", {"cve_id": "CVE-2000-0001"})], "?"])
        self.assertTrue(any("CVE-2000-0001" in p for p in trial["no_recording"]))

    def test_expected_facts_match_the_source(self):
        def record(cve):
            return replay.saved[f"GET https://cveawg.mitre.org/api/cve/{cve}"]

        def scores(cve):
            containers = json.loads(record(cve)["body"])["containers"]
            return {metric[k]["baseScore"] for c in [containers["cna"], *containers["adp"]]
                    for metric in c.get("metrics", []) for k in metric if k.startswith("cvss")}

        self.assertEqual(scores("CVE-2021-44228"), {10.0})
        self.assertEqual(scores("CVE-2026-135103"), {7.5})
        self.assertEqual(record("CVE-2023-98765")["status"], 404)


if __name__ == "__main__":
    unittest.main()
