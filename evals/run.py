"""Run the evaluation: `python -m evals.run` (see evals/README.md).

Each trial sends one question through the app's real /send route, with a real
model, an empty database and recorded web lookups, then grades what happened.
"""
import argparse
import json
import os
import signal
import sys
import tempfile
import uuid
from datetime import datetime
from pathlib import Path

# These must be set before the app is imported, because it reads them on import.
# Empty values beat the ones in .env, so every machine runs the same setup. The
# Groq fact-check is off because it would hide the agent's own mistakes.
_startup_dir = tempfile.TemporaryDirectory()
os.environ.update({
    "DB_PATH": str(Path(_startup_dir.name) / "startup.db"),
    "SECRET_KEY": "eval", "SECURE_COOKIES": "0", "LOG_LEVEL": "CRITICAL",
    "REDIS_URL": "memory://", "ENABLED_SOURCES": "",
    "GROQ_API_KEY": "", "EXA_API_KEY": "", "SOCKET_API_KEY": "",
    "CISCO_API_KEY": "", "CISCO_CLIENT_SECRET": "", "NVD_API_KEY": "",
})

import db
import main as app_main
import monitoring
import telemetry
from evals import replay
from evals.tasks import TASKS, Task

RESULTS = Path(__file__).with_name("results")
TIME_LIMIT = 300   # seconds per trial; the agent loop has no limit of its own

# Background jobs would call the web and Opus, and the agent never sees them.
monitoring.ensure_scheduler = lambda: None
monitoring.ensure_kev_status = lambda cve_id: False
app_main.limiter.enabled = False

# The lookups a CVE question can lead to. Others (such as a vendor's advisory
# page) show up as "no recording" in the results if the agent tries them.
RECORDED_TOOLS = {
    "parse_nvd_cve": "cve_id", "fetch_cveorg": "cve_id", "fetch_euvd_cve": "cve_id",
    "fetch_exploitdb": "cve_id", "query_epss": "cve_ids",
}


def record(tasks: list[Task]) -> None:
    replay.install(record=True)
    sources = {m.NAME: m for m in app_main.SOURCE_MODULES}
    for cve in sorted({t.cve for t in tasks}):
        for tool, arg in RECORDED_TOOLS.items():
            try:
                sources[tool].fetch(**{arg: cve})
            except Exception as exc:
                replay.problems.append(f"{tool} {cve}: {exc}")
    replay.save()
    print(f"{len(replay.saved)} lookups in {replay.FILE.name}")
    for problem in replay.problems:
        print(f"  not recorded: {problem}")


def _out_of_time(*_):
    raise TimeoutError(f"no answer after {TIME_LIMIT}s")


def run_trial(task: Task) -> dict:
    """One question, one fresh database. Returns what the agent said and did."""
    with tempfile.TemporaryDirectory() as tmp:
        db._DB_PATH = str(Path(tmp) / "trial.db")
        db.init_db()
        db.create_user("eval", "eval", "eval@example.invalid", "-")
        replay.problems.clear()
        browser = app_main.app.test_client()
        with browser.session_transaction() as session:
            session.update(user_id="eval", csrf_token="eval")
        conv_id = str(uuid.uuid4())

        # Repeats every 10s, since the app's own error handling may catch one.
        signal.signal(signal.SIGALRM, _out_of_time)
        signal.setitimer(signal.ITIMER_REAL, TIME_LIMIT, 10)
        try:
            body = browser.post("/send", headers={"X-CSRF-Token": "eval"}, json={
                "message": task.ask, "conversation_id": conv_id}).get_data(as_text=True)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)

        events = db.get_telemetry_events()
        chat = app_main.chats.pop(conv_id, None)
        trial = {
            "task": task.id,
            "tools": [e["name"] for e in events if e["kind"] == "tool"],
            "infrastructure": db.get_infrastructure(),
            "no_recording": sorted(set(replay.problems)),
            "cost_usd": sum(telemetry.event_cost(e) for e in events),
            "transcript": [{"role": m["role"], "content": app_main._serialize_content(m["content"])}
                           for m in (chat.messages if chat else [])],
        }

    # The last event is the finished answer, or the error that stopped it.
    last = json.loads(body.strip().split("\n\n")[-1].removeprefix("data: "))
    if last.get("done"):
        trial["reply"] = last["reply"]
        trial["checks"] = {name: check(trial) for name, check in task.checks.items()}
        trial["passed"] = all(trial["checks"].values())
    else:
        trial["error"] = last.get("error", body)
    return trial


def report(task: Task, trials: list[dict]) -> str:
    """Trials that crashed are counted apart: a network error says nothing
    about how good the agent is."""
    graded = [t for t in trials if "error" not in t]
    lines = [f"{task.id}: {sum(t['passed'] for t in graded)} of {len(graded)} passed"]
    for name in task.checks:
        lines.append(f"    {sum(t['checks'][name] for t in graded)} of {len(graded)}  {name}")
    lines += [f"    not graded: {t['error']}" for t in trials if "error" in t]
    lines += [f"    no recording: {p}" for p in sorted({p for t in trials for p in t["no_recording"]})]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m evals.run", description="Evaluate the chat agent.")
    parser.add_argument("--task", choices=[t.id for t in TASKS], help="run only this task")
    parser.add_argument("--trials", type=int, default=3, help="runs per task (default 3)")
    parser.add_argument("--record", action="store_true",
                        help="save the web lookups again instead of running the agent (free)")
    args = parser.parse_args()
    tasks = [t for t in TASKS if args.task in (None, t.id)]

    if args.record:
        record(tasks)
        return
    if not os.getenv("ANTHROPIC_API_KEY"):
        sys.exit("ANTHROPIC_API_KEY is not set. Add it to .env. Running the agent makes paid calls.")

    replay.install()
    folder = RESULTS / datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    folder.mkdir(parents=True)
    cost, summary = 0.0, []
    for task in tasks:
        trials = []
        for n in range(1, args.trials + 1):
            trial = run_trial(task)
            (folder / f"{task.id}-{n}.json").write_text(json.dumps(trial, indent=2))
            trials.append(trial)
            cost += trial["cost_usd"]
        summary.append(report(task, trials))
        print(summary[-1], flush=True)
    summary.append(f"Cost: ${cost:.2f}, not counting Opus advisor calls (the app doesn't log them)")
    print(summary[-1])
    (folder / "summary.txt").write_text("\n".join(summary) + "\n")
    print(f"Full transcripts: {folder}")


if __name__ == "__main__":
    main()
