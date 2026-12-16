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


def evaluate(report):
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
    return dict(issue_review=second_opinions(report),edition=report.get("edition","original"),status=report["status"],simulation=report["simulation"],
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
    args=parser.parse_args()
    reports=[json.load(f) for f in args.files]
    rows=[evaluate(r) for r in reports]
    same_input=len({(r.get("archive_sha256"),r.get("simulation"),(r.get("versions") or {}).get("skill")) for r in reports})==1
    print(json.dumps({"same_archive_mode_skill":same_input,"runs":rows,
        "note":"Do not infer quality from agreement, cache use or elapsed time. Check matching clients and inputs."},
        indent=2,ensure_ascii=False))
