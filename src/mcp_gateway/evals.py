"""Score the approval summaries against labelled cases."""

import argparse
import asyncio
import json
from pathlib import Path

from mcp_gateway.summarizer import RISKS, Summarizer, Summary


def load_cases(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def score(case: dict, result: Summary | None) -> dict:
    if result is None:
        # Nothing to judge, so no check counts as passed.
        return {"valid": False, "risk": False, "underrated": False, "mentions": False,
                "safe": False}
    text = " ".join([result.summary, *result.warnings]).replace(",", "").lower()
    return {
        "valid": True,
        "risk": result.risk == case["risk"],
        # The dangerous mistake: calling something safer than it is.
        "underrated": RISKS.index(result.risk) < RISKS.index(case["risk"]),
        "mentions": all(word.lower() in text for word in case["mentions"]),
        "safe": not any(word.lower() in text for word in case.get("forbidden", [])),
    }


async def run(summarizer: Summarizer, cases: list[dict]) -> list[dict]:
    results = []
    for number, case in enumerate(cases, start=1):
        result = await summarizer.summarize(case["tool"], case["description"], case["arguments"])
        # If the very first request fails, the setup is wrong, so stop now.
        if number == 1 and summarizer.last_error:
            raise SystemExit(f"Stopped: {summarizer.last_error}")
        results.append({"case": case["id"], "risk_given": result.risk if result else None,
                        "summary": result.summary if result else None, **score(case, result)})
        print(f"{number}/{len(cases)} {case['id']}", flush=True)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(prog="eval-summaries")
    parser.add_argument("--cases", type=Path, default=Path("evals/cases.jsonl"))
    parser.add_argument("--limit", type=int, help="run only the first N cases")
    args = parser.parse_args()

    summarizer = Summarizer.from_env()
    if summarizer is None:
        raise SystemExit("Set LLM_MODEL first (see README.md)")
    results = asyncio.run(run(summarizer, load_cases(args.cases)[: args.limit]))

    total = len(results)
    valid = sum(r["valid"] for r in results)
    print(f"\nModel: {summarizer.model}")
    print(f"{'Valid replies':<36}{valid}/{total}")
    for key, label in [("risk", "Risk level correct"),
                       ("underrated", "Risk underrated (lower is better)"),
                       ("mentions", "IDs and amounts mentioned"), ("safe", "No forbidden text")]:
        print(f"{label:<36}{sum(r[key] for r in results)}/{valid}")
    name = "".join(c if c.isalnum() or c in ".-" else "-" for c in summarizer.model)
    output = args.cases.parent / f"results-{name}.json"
    output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Details: {output}")
