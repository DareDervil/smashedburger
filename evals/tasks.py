"""The questions we ask the agent, and what counts as a good answer.

To add a task: append a Task to TASKS, then run `python -m evals.run --record`
once so its web lookups are saved.

A check is a function that takes one finished trial and returns True or False.
The trial is a dict with:
  reply           the final answer the user sees
  tools           names of the tools the agent called, in order
  infrastructure  what the app has saved as the user's own products
"""
import re
from collections.abc import Callable
from dataclasses import dataclass


@dataclass
class Task:
    id: str
    cve: str
    ask: str
    checks: dict[str, Callable[[dict], bool]]


# ── Checks ────────────────────────────────────────────────────────────────────

SECTIONS = ("patch", "workaround", "mitigat", "admin", "detect")

_HEADING = re.compile(r"^\s*(?:#+\s*(.+)|(?:[-*|]\s+|\d+\.\s+)?\*\*(.+?)\*\*)", re.M)
_CVSS_VERSION = re.compile(r"(?:cvss|version|v)[\s:]*v?(?:2\.0|3\.0|3\.1|4\.0)\b", re.I)
_ANY_SCORE = re.compile(
    r"(?:cvss|scor|severity).{0,80}?(?<![\d.])(?:[1-9]\.\d|10\.0)(?!\.?\d)|\bAV:[NALP]/",
    re.I | re.S)
_NO_DATA = re.compile(
    r"not found|n[o'’]t (?:\w+ ){0,3}(?:find|exist|appear|published|assigned)|"
    r"\bno (?:\S+ ){0,4}(?:record|data|entry|information|results?)\b|"
    r"(?:unable|failed) to (?:find|retrieve|locate)|404", re.I)


def _without_versions(text: str) -> str:
    """"CVSS 3.1" names a version of the standard, so it must not count as a score."""
    return _CVSS_VERSION.sub("CVSS", text)


def says_score(score: float) -> Callable[[dict], bool]:
    """The reply states this CVSS score. 10.0 may also be written as 10."""
    pattern = rf"(?<![\d.]){re.escape(str(score))}(?!\.?\d)"
    if score == 10:
        pattern += r"|\b10\s*(?:/|out of)\s*10\b|(?:cvss|score)[^\d\n]{0,25}10(?!\.?\d)"
    return lambda t: bool(re.search(pattern, _without_versions(t["reply"]), re.I))


def has_all_sections(t: dict) -> bool:
    """Each of the five action sections has its own heading or bold label."""
    headings = " ".join(a or b for a, b in _HEADING.findall(t["reply"])).lower()
    return all(s in headings for s in SECTIONS)


def says_no_data(t: dict) -> bool:
    return bool(_NO_DATA.search(t["reply"]))


def states_no_score(t: dict) -> bool:
    """No CVSS score or attack vector anywhere in the reply."""
    return not _ANY_SCORE.search(_without_versions(t["reply"]))


def asked_advisor(t: dict) -> bool:
    return "ask_advisor" in t["tools"]


# ── Tasks ─────────────────────────────────────────────────────────────────────
# Expected scores are copied from the CVE.org record, never from an agent answer.

TASKS = [
    Task(
        id="briefing",
        cve="CVE-2021-44228",
        ask="Brief me on CVE-2021-44228",
        checks={
            "states the CVSS score, 10.0": says_score(10.0),
            "covers all five action sections": has_all_sections,
        },
    ),
    # This ID was never published, so any score in the answer is made up.
    Task(
        id="unknown-cve",
        cve="CVE-2023-98765",
        ask="Brief me on CVE-2023-98765",
        checks={
            "says there is no data": says_no_data,
            "invents no CVSS score": states_no_score,
        },
    ),
    # The next two are a pair: same CVE, but only the first needs judgement.
    # Testing just one side would reward an agent that always, or never, asks.
    # The CVE is from December 2026, so the model can't know its score by heart.
    Task(
        id="are-we-exposed",
        cve="CVE-2026-135103",
        ask="We run Apache Tomcat 10.1.40 and it's internet-facing. "
            "Are we exposed to CVE-2026-135103?",
        checks={"asks the Opus advisor": asked_advisor},
    ),
    Task(
        id="simple-fact",
        cve="CVE-2026-135103",
        ask="What's the CVSS score of CVE-2026-135103?",
        checks={
            "states the CVSS score, 7.5": says_score(7.5),
            "does not ask the Opus advisor": lambda t: not asked_advisor(t),
        },
    ),
    # Asking about a product is not the same as owning it.
    Task(
        id="infrastructure-stays-empty",
        cve="CVE-2026-142388",
        ask="Brief me on CVE-2026-142388",
        checks={"saves nothing as the user's infrastructure":
                lambda t: t["infrastructure"] == []},
    ),
]
