"""Ask Fortis about every alert, then compare its verdicts with the answer key.

How to use it (Fortis must already be open with a model selected):
    python evaluation/run_evaluation.py --label baseline
    python evaluation/run_evaluation.py --label baseline --runs 3
    python evaluation/run_evaluation.py --label triage --triage

To use different alerts, add --alerts and --answers with file names from this folder.

Written with help from Claude (Anthropic). The alerts, scoring rules and
answers are my own.
"""
import argparse
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERDICTS = ["Compromised", "Needs checking", "Fine"]

# Every alert gets exactly the same question, so the test is fair.
# Don't change this between the "before" and "after" tests.
QUESTION = """You are helping a Tier 1 security analyst at a university. Assess this security alert.

{alert}

Start your answer with one line in exactly this format:
VERDICT: <your choice>

Choose one of these:
- Compromised: the account has probably been taken over, so act now
- Needs checking: it is unclear, or someone needs to follow up with the user
- Fine: there is a normal explanation, so no action is needed

Then explain which clues led you there and what the analyst should do next."""

# Side test only: the same question, but Fortis explains first and decides last.
QUESTION_VERDICT_LAST = """You are helping a Tier 1 security analyst at a university. Assess this security alert.

{alert}

First explain which clues matter and what the analyst should do next.

Then choose one of these:
- Compromised: the account has probably been taken over, so act now
- Needs checking: it is unclear, or someone needs to follow up with the user
- Fine: there is a normal explanation, so no action is needed

End your answer with one line in exactly this format:
VERDICT: <your choice>"""


def read_alerts(name="alerts.md"):
    """Split the alerts file into {alert number: alert text}."""
    text = (HERE / name).read_text(encoding="utf-8")
    parts = re.split(r"^## Alert (\d+).*$", text, flags=re.M)
    return {int(parts[i]): parts[i + 1].strip() for i in range(1, len(parts), 2)}


def read_answers(name="answer-key.md"):
    """Read the correct verdicts from the answers file."""
    answers = {}
    for line in (HERE / name).read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) > 1 and cells[0].isdigit():
            if cells[1] not in VERDICTS:
                sys.exit(f"Alert {cells[0]}: '{cells[1]}' is not one of {VERDICTS}")
            answers[int(cells[0])] = cells[1]
    return answers


def find_verdict(reply):
    """Find the verdict in Fortis's reply, or None if there isn't a clear one."""
    found = re.findall(r"verdict\W*(compromised|needs checking|fine)\b", reply, flags=re.I)
    choices = {f.lower() for f in found}
    if len(choices) != 1:
        return None
    return next(v for v in VERDICTS if v.lower() in choices)


def call(url, method="GET", data=None):
    """Send a request to Fortis on this computer and return its answer."""
    body = json.dumps(data).encode("utf-8") if data is not None else None
    request = urllib.request.Request(
        url, data=body, method=method, headers={"Content-Type": "application/json"}
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=1800) as response:
        return json.loads(response.read().decode("utf-8"))


def ask_triage(url, alert):
    """Use the Triage alert feature instead of the chat."""
    result = call(url + "/triage", "POST", {"alert": alert})
    clues = "\n".join(
        f"- {c['name']} ({c['strength']})" + (f", {c['attack_id']} {c['attack_name']}" if c["attack_id"] else "")
        for c in result["clues"]
    ) or "- None"
    return f"VERDICT: {result['verdict']}\n\nPriority: {result['priority']}\n\nRule: {result['rule']}\n\nClues:\n\n{clues}"


def git(*args):
    try:
        out = subprocess.run(["git", *args], cwd=HERE, capture_output=True, text=True)
        return out.stdout.strip()
    except OSError:
        return ""


def summarise(results):
    """Work out the scores."""
    total = len(results)
    attacks = [r for r in results if r["expected"] == "Compromised"]
    fine = [r for r in results if r["expected"] == "Fine"]
    return {
        "answers": total,
        "correct": sum(r["correct"] for r in results),
        "accuracy_percent": round(100 * sum(r["correct"] for r in results) / total, 1),
        # For each verdict: how many Fortis got right, out of how many there were.
        "by_verdict": {
            v: [sum(r["correct"] for r in results if r["expected"] == v),
                sum(r["expected"] == v for r in results)]
            for v in VERDICTS
        },
        "compromised_total": len(attacks),
        "compromised_not_caught": sum(r["fortis"] != "Compromised" for r in attacks),
        "compromised_called_fine": sum(r["fortis"] == "Fine" for r in attacks),
        "fine_total": len(fine),
        "fine_called_compromised": sum(r["fortis"] == "Compromised" for r in fine),
        "no_clear_verdict": sum(r["fortis"] is None for r in results),
        "average_seconds": round(sum(r["seconds"] for r in results) / total, 1),
    }


def save(path, info, results):
    """Save everything as .json (full answers) and .md (easy to read)."""
    s = summarise(results)
    data = {**info, "summary": s, "results": results}
    path.with_suffix(".json").write_text(
        json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    lines = [
        f"# Results: {info['label']}", "",
        f"- Date: {info['date']}",
        f"- Model: {info['model']}",
        f"- Alerts: {info['alerts_file']}",
        f"- Code version: {info['commit']}",
        f"- Correct: {s['correct']} out of {s['answers']} ({s['accuracy_percent']}%)",
        *[f"- {v}: {right} out of {n} correct" for v, (right, n) in s["by_verdict"].items()],
        f"- Compromised alerts not caught: {s['compromised_not_caught']} out of {s['compromised_total']}"
        f" ({s['compromised_called_fine']} called Fine)",
        f"- Fine alerts called Compromised: {s['fine_called_compromised']} out of {s['fine_total']}",
        f"- No clear verdict: {s['no_clear_verdict']}",
        f"- Average time per answer: {s['average_seconds']} seconds", "",
        "| Run | Alert | Correct verdict | Fortis said | Match | Seconds |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| {r['run']} | {r['alert']} | {r['expected']} | {r['fortis'] or 'No clear verdict'} "
            f"| {'Yes' if r['correct'] else 'No'} | {r['seconds']} |"
        )
    lines += ["", "## Full answers"]
    for r in results:
        lines += ["", f"### Run {r['run']}, alert {r['alert']}", "", r["reply"]]
    path.with_suffix(".md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return s


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="baseline", help="a name for this test")
    parser.add_argument("--runs", type=int, default=1, help="how many times to ask each alert")
    parser.add_argument("--verdict-last", action="store_true",
                        help="side test: Fortis explains first, then gives its verdict")
    parser.add_argument("--triage", action="store_true",
                        help="test the Triage alert feature instead of the chat")
    parser.add_argument("--alerts", default="alerts.md", help="alerts file to use")
    parser.add_argument("--answers", default="answer-key.md", help="answers file to use")
    parser.add_argument("--url", default="http://127.0.0.1:8757")
    args = parser.parse_args()
    if args.runs < 1 or not re.fullmatch(r"[A-Za-z0-9_-]+", args.label):
        sys.exit("--runs must be 1 or more, and --label can only use letters, numbers, - and _")

    question = QUESTION_VERDICT_LAST if args.verdict_last else QUESTION
    try:
        alerts, answers = read_alerts(args.alerts), read_answers(args.answers)
    except FileNotFoundError as error:
        sys.exit(f"Can't find {error.filename}")
    if not alerts or set(alerts) != set(answers):
        sys.exit(f"{args.alerts} and {args.answers} don't have the same alert numbers.")

    try:
        status = call(args.url + "/api/model/status")
    except urllib.error.URLError:
        sys.exit("Can't reach Fortis. Open the app first, then run this again.")
    if status.get("warning") and not args.triage:
        sys.exit("Fortis has no working model: " + str(status["warning"]))

    now = datetime.now()
    info = {
        "label": args.label,
        "date": now.strftime("%Y-%m-%d %H:%M"),
        "model": Path(str(status.get("active_model")).replace("\\", "/")).name,
        "commit": git("rev-parse", "--short", "HEAD")
        + (" (with uncommitted changes)" if git("status", "--porcelain", "--untracked-files=no") else ""),
        "alerts_file": args.alerts,
        "question": question,
    }
    if args.triage:
        info["model"] = "None (the triage rules pick the verdict)"
        info["question"] = "None (the alert goes straight to the Triage alert feature)"
    folder = HERE / "results"
    folder.mkdir(exist_ok=True)
    path = folder / f"{args.label}-{now:%Y%m%d-%H%M%S}"

    # A new, empty engagement means no old files can affect the answers.
    engagement = None if args.triage else call(args.url + "/engagements", "POST", {
        "client_name": "Evaluation", "engagement_name": path.name,
    })["id"]

    results, summary = [], None
    try:
        for run in range(1, args.runs + 1):
            for number, alert in alerts.items():
                print(f"Run {run}, alert {number}: asking Fortis...", flush=True)
                start = time.time()
                if args.triage:
                    reply = ask_triage(args.url, alert)
                else:
                    reply = call(args.url + "/chat", "POST", {
                        "engagement_id": engagement,
                        "message": question.format(alert=alert),
                    })["reply"]
                verdict = find_verdict(reply)
                results.append({
                    "run": run, "alert": number, "expected": answers[number],
                    "fortis": verdict, "correct": verdict == answers[number],
                    "seconds": round(time.time() - start, 1), "reply": reply,
                })
                summary = save(path, info, results)  # save as we go, in case it stops
                r = results[-1]
                print(f"   Fortis: {verdict or 'no clear verdict'} | correct: {r['expected']} | {r['seconds']}s")
    except urllib.error.HTTPError as error:
        print(f"\nStopped: Fortis returned error {error.code}. Check the Fortis terminal.")
    except (urllib.error.URLError, OSError) as error:
        print(f"\nStopped: lost contact with Fortis ({error}).")
    except KeyboardInterrupt:
        print("\nStopped by you.")
    finally:
        if engagement:
            try:
                call(f"{args.url}/engagements/{engagement}", "DELETE")
            except OSError:
                pass

    expected = len(alerts) * args.runs
    if summary:
        print(f"\nScore: {summary['correct']} out of {summary['answers']} ({summary['accuracy_percent']}%)")
        for verdict, (right, n) in summary["by_verdict"].items():
            print(f"   {verdict}: {right} out of {n}")
        print(f"Saved to evaluation/results/{path.name}.md")
    if len(results) < expected:
        sys.exit(f"INCOMPLETE: only {len(results)} of {expected} answers. Don't use this as your baseline.")


if __name__ == "__main__":
    main()
