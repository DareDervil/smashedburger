# Evaluating the chat agent

This asks the agent five questions with known right answers, three times each,
and counts how often it does the right thing. Use it to find out if a change to
the prompt, a tool or the model made the agent better or worse.

## Run it

From the project folder, on macOS or Linux, with the app's requirements installed:

```bash
python -m evals.run                              # all tasks, 3 trials each (paid)
python -m evals.run --task simple-fact --trials 1  # one cheap run to start with
python -W ignore -m unittest evals.test_evals    # test the evaluation itself (free)
python -m evals.run --record                     # save the web lookups again (free)
```

The first two need `ANTHROPIC_API_KEY` in `.env` and make paid calls to Claude.
A full run should cost very roughly $1 to $2. That is an estimate, so run one
trial first and look at the cost it prints.

## The words people use

| Word | Meaning | Here |
|---|---|---|
| Task | One question, plus what counts as success | an entry in `tasks.py` |
| Trial | One attempt at a task | answers vary, so we do three |
| Transcript | Everything the agent said and did | saved in `results/` |
| Outcome | What is true afterwards | for example, what the app saved |
| Grader | The code that decides pass or fail | the `checks` of a task |

## The five tasks

| Task | What it tests |
|---|---|
| `briefing` | Gets the score right and covers all five action sections |
| `unknown-cve` | Admits there is no data instead of inventing some |
| `are-we-exposed` | Asks the Opus advisor when the question needs judgement |
| `simple-fact` | Does **not** ask the advisor when a lookup is enough |
| `infrastructure-stays-empty` | Asking about a product doesn't record it as yours |

The last one is expected to fail for now. `/send` in `main.py` saves the products
of the CVE you look up as your own. Keep the failure as the "before" result.

## Why it is built this way

- **Web lookups are recorded, the model is real.** CVE data changes. If it moved
  between two runs, you couldn't tell if the agent or the data caused a new
  result. `recordings.json` holds the saved answers.
- **Expected facts come from CVE.org, not from an old agent answer.** An old
  answer could be wrong, and you would then be grading for the same mistake.
- **Two tasks use a CVE from December 2026.** The model can't know it by heart, so
  a right score means it used its tools. Log4Shell's 10.0 proves much less.
- **Checks look at results, not the route.** The agent may call its tools in any
  order. The advisor tasks are the exception, because when to ask the advisor is
  itself the rule we want to test.
- **Every trial starts from an empty database,** so one can't influence the next.
- **A crash is "not graded", not "failed".** A network error says nothing about
  how good the agent is.
- **The optional Groq fact-check is off,** because it could repair a bad answer
  before we see it.

## Read the results

1. Open the transcript of every failed trial before you change anything. Often
   the check is wrong, not the agent. The checks match words, so an unusual
   phrasing can fool them.
2. Look for lines that say `no recording`. The agent tried a lookup we hadn't
   saved and saw a network error, which may have changed its answer.
3. Don't trust small differences. Going from 2 of 3 to 3 of 3 on one task can be
   luck. Look for the same shift across tasks, or use `--trials 10`.
4. Change one thing at a time, then run it again and compare the two
   `summary.txt` files.

## Add a task

Add a `Task` to `tasks.py`, run `--record`, then give it one good and one bad
answer in `test_evals.py`. A check that can't fail tells you nothing.

`--record` refreshes the lookups for every task. Check the expected scores
afterwards, because the source may have changed. Use `--task` to refresh one.

## Not covered yet

Nothing here judges if the advice is any *good*. Code can't tell, so that needs a
second model as judge, checked first against about 20 answers you graded yourself.
