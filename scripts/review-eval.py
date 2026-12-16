"""Local comparison of complete review exports. Print counts only, never source or notes."""
import argparse
from collections import Counter, defaultdict
import json
from math import ceil
from statistics import median


def timing(values):
    values=sorted(x for x in values if isinstance(x,(float,int)))
    return {"n":len(values),"median":median(values) if values else None,
            "p95":values[ceil(.95*len(values))-1] if values else None}


def second_opinions(report):
    """Count only observed decisions. No labels are inferred for missing feedback."""
    groups = defaultdict(Counter)
    human = Counter()
    unscored = 0
    for row in report["findings"]:
        score = row.get("confidence")
        if not row.get("receipt") or type(score) is not int or not 0 <= score <= 100:
            unscored += 1
            continue
        band = "80-100" if score >= 80 else "50-79" if score >= 50 else "0-49"
        last = row["history"][-1] if row["history"] else {}
        verdict = last.get("verdict", "pending")
        groups[band][verdict] += 1
        if verdict in ("confirmed", "false_positive"):
            human[row["challenge"]["verdict"]+" / "+verdict] += 1
    by_score = {}
    for band, counts in sorted(groups.items()):
        n = counts["confirmed"] + counts["false_positive"]
        by_score[band] = {"counts": counts, "labeled": n,
                          "confirmed_fraction": counts["confirmed"]/n if n else None}
    calls = [a for a in report.get("attempts", []) if a["stage"] == "project_challenge"]
    elapsed = sum(a.get("elapsed_ms") or 0 for a in report.get("attempts", []))
    spent = sum(a.get("elapsed_ms") or 0 for a in calls)
    return {"elapsed_ms": spent, "attempt_time_pct": round(100*spent/elapsed, 2) if elapsed else None,
            "routing": report.get("progress", {}).get("review"), "by_score": by_score,
            "unscored": unscored, "human_outcomes": human, "attempts": len(calls),
            "cli_samples": sum(a["metrics"].get("cli_ms") is not None for a in calls),
            "cli_ms": sum(a["metrics"].get("cli_ms") or 0 for a in calls),
            "batch_size": timing(a["metrics"].get("batch_size") for a in calls if a["kind"]=="request")}


def policy_quality(report, labels=None):
    """Count grounded check receipts separately from manual judgments; never print labels."""
    units = report.get("work_items", [])
    paths = {row["id"]: row["path"] for row in report.get("files", [])}
    checks, delivery, human = Counter(), Counter(), Counter()
    records = {}
    for unit in units:
        a = unit.get("assessment") or {}
        if "checks" not in a:
            continue
        delivery[a["delivery"]] += 1
        outcomes = {}
        for group in a["checks"]:
            for key in group["rules"]:
                outcomes[key] = group["state"]
        for observation in a["observations"]:
            key = observation["rule"]
            # A unit with multiple opinions for one rule counts once.
            if outcomes.get(key) != "deviation":
                outcomes[key] = observation["verdict"]
        for key, outcome in outcomes.items():
            if key.startswith("SC-ORG-"):
                checks[outcome] += 1
                records[(paths[unit["file_id"]], unit["start"], unit["end"], key)] = outcome
    for row in report["findings"]:
        if row["rule"].startswith("SC-ORG-") and row.get("history"):
            human[row["history"][-1]["verdict"]] += 1
    n = human["confirmed"] + human["false_positive"]
    knowledge = report.get("knowledge") or {}
    result = dict(security_version=knowledge.get("security") or knowledge.get("enterprise"),
                  check_outcomes=checks, unit_delivery=delivery, human=human,
                  fraction_confirmed_among_decided=human["confirmed"]/n if n else None)
    if labels is None:
        return result
    if (not labels.get("archive_sha256") or labels["archive_sha256"] != report.get("archive_sha256")
            or report["simulation"] or not result["security_version"]):
        raise ValueError("Labels require the same archive and a non-simulated security review report")
    allowed = {"na", "conforms", "missing", "deviation", "uncertain"}
    table, seen = Counter(), set()
    for row in labels["items"]:
        key = (row["path"], row["start"], row["end"], row["rule"])
        expected = row["state"]
        if (key in seen or expected not in allowed or row["rule"] not in report["knowledge"]["mandatory"]
                or row["path"] not in paths.values() or type(row["start"]) is not int
                or type(row["end"]) is not int or not 1 <= row["start"] <= row["end"]):
            raise ValueError("Duplicate or invalid label in evaluation set")
        seen.add(key)
        table[(expected, records.get(key, "unscored"))] += 1
    scored = sum(n for (_, actual), n in table.items() if actual != "unscored")
    matched = sum(n for (expected, actual), n in table.items() if expected == actual)
    result["comparison"] = dict(total=len(seen), scored=scored, unscored=len(seen)-scored,
                                agreement=matched/scored if scored else None,
                                matrix={f"{e} / {a}": n for (e, a), n in table.items()})
    return result


def evaluate(report, labels=None):
    attempts=report.get("attempts",[])
    groups=defaultdict(list)
    cli=Counter()
    for item in attempts:
        m=item["metrics"]
        groups[m.get("call",item["id"])].append(item)
        if m.get("cli_started"):
            cli[(m.get("cli_version"),m.get("model"))]+=1
    cached, uncached, missing=[],[],0
    for item in attempts:
        m=item["metrics"]
        hit=m.get("cache_read_input_tokens")
        if hit is None:
            missing+=1
        elif item["status"] in ("valid","committed"):
            (cached if hit else uncached).append(m.get("cli_ms"))
    records=report["findings"]
    opinions=Counter()
    outcomes=Counter()
    latest=[]
    references=invalid=0
    for r in records:
        if r.get("receipt"):
            opinions[r["challenge"]["verdict"]]+=1
        else:
            opinions["no_receipt"]+=1
        decision=r["history"][-1] if r["history"] else {}
        if decision:
            latest.append(decision)
        outcomes[(r["assessment"]["verdict"],r["challenge"]["verdict"] if r.get("receipt") else "missing",
                  decision.get("verdict","pending"))]+=1
        scope=r["scope"][0]
        for key in r["assessment"]["references"]:
            references+=1
            cite=r["evidence"].get(key)
            if not cite or (key.startswith("L") and (cite["path"]!=scope["path"]
                 or not scope["start"]<=cite["line"]<=scope["end"] or key!="L"+str(cite["line"]))):
                invalid+=1
    for calls in groups.values():
        calls.sort(key=lambda c:c["metrics"].get("sequence",0))
    passed=sum(calls[0]["status"] in ("valid","committed") for calls in groups.values())
    earliest=min((a["started"]+a["elapsed_ms"]/1000 for a in attempts if a["stage"]=="project_challenge"
                  and a["status"]=="committed" and a["elapsed_ms"] is not None),default=None)
    return dict(policy_quality=policy_quality(report, labels),issue_review=second_opinions(report),edition=report.get("edition","original"),status=report["status"],simulation=report["simulation"],
        wall_seconds=report["updated"]-report["created"],first_completed_challenge_s=round(earliest-report["created"],2) if earliest else None,
        cli_profiles=[{"version":k[0],"model":k[1],"requests":v} for k,v in cli.items()],
        attempts=len(attempts),logical_requests=len(groups),first_pass=passed/len(groups) if groups else None,
        retries=sum(x["kind"]=="retry" for x in attempts),corrections=sum(x["kind"]=="correction" for x in attempts),
        cli_ms=timing(a["metrics"].get("cli_ms") for a in attempts),
        cached_cli_ms=timing(cached),uncached_cli_ms=timing(uncached),cache_unreported=missing,
        output_tokens=timing(a["metrics"].get("output_tokens") for a in attempts),
        prompt_bytes=timing(a["metrics"].get("prompt_bytes") for a in attempts),
        visible_chars=timing(a["metrics"].get("visible_chars") for a in attempts),
        stages=report.get("runtime",{}).get("stages",{}),coverage=report["coverage"]["files"],
        opinions=opinions,decisions={" / ".join(k):n for k,n in outcomes.items()},
        review_seconds=timing(d.get("review_seconds") for d in latest),
        feedback=Counter(d.get("feedback","unreported") for d in latest),
        references=references,invalid_primary_mappings=invalid,semantic_accuracy="requires_human_labels")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("files",nargs="+",type=argparse.FileType("r",encoding="utf8"))
    parser.add_argument("--labels",type=argparse.FileType("r",encoding="utf8"))
    args=parser.parse_args()
    labels=json.load(args.labels) if args.labels else None
    reports=[json.load(f) for f in args.files]
    rows=[evaluate(r, labels) for r in reports]
    same_input=len({(r.get("archive_sha256"),r.get("simulation"),(r.get("versions") or {}).get("skill")) for r in reports})==1
    print(json.dumps({"same_archive_mode_skill":same_input,
        "same_policy_resources":len({json.dumps((r.get("knowledge") or {}).get("resources"), sort_keys=True)
                                     for r in reports})==1,"runs":rows,
        "note":"Do not infer quality from agreement, cache use or elapsed time. Check matching clients and inputs."},
        indent=2,ensure_ascii=False))
