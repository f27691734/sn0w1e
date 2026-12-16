"""Sanitized, durable call measurements. An attempt is distinct from a committed receipt."""
import os
import re
import time
from collections import Counter
from uuid import uuid4

from sqlalchemy import func, select, update

from .archive import ReviewError
from .models import ReviewCall, ReviewJob

TOKENS = ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")
TIMING = ("first_event_ms", "first_progress_ms", "first_text_ms", "last_progress_ms", "cli_ms",
          "peak_group_rss_bytes", "free_bytes", "idle_seconds", "timeout_seconds", "cli_output_bytes")


def limits():
    return {k: max(0, int(os.getenv("REVIEW_" + k.upper(), v))) for k, v in
            (("max_calls", 4096), ("max_seconds", 86400), ("min_free_mb", 1024))}


def sanitize(payload):
    if not isinstance(payload, dict):
        return {}
    data = {k: v for k, v in payload.items() if k in (*TOKENS, *TIMING) and type(v) is int and 0 <= v < 2**53}
    for field in ("model", "cli_version", "effort"):
        if re.fullmatch(r"[A-Za-z0-9_./:+-]{1,100}", str(payload.get(field) or "")):
            data[field] = str(payload[field])
    for field in ("partial_supported", "cli_started"):
        if type(payload.get(field)) is bool:
            data[field] = payload[field]
    if type(payload.get("exit_code")) is int:
        data["exit_code"] = payload["exit_code"]
    return data


class Attempt:
    def __init__(self, factory, job, name, unit, kind, metrics):
        self.id, self.factory, self.job = str(uuid4()), factory, job
        self.start = time.monotonic()
        self.metrics = metrics
        self.limits = limits()
        with factory.begin() as db:
            live = db.get(ReviewJob, job.id, with_for_update=True)
            if live.claim != job.claim or live.status != "running":
                raise ReviewError("cancelled")
            count, spent = db.execute(select(func.count(), func.sum(ReviewCall.elapsed_ms)).where(
                ReviewCall.job_id == job.id)).one()
            if self.limits["max_calls"] and count >= self.limits["max_calls"]:
                raise ReviewError("call_budget_exhausted")
            self.remaining = self.limits["max_seconds"] - (spent or 0) / 1000
            if self.limits["max_seconds"] and self.remaining <= 0:
                raise ReviewError("time_budget_exhausted")
            self.metrics["sequence"] = count + 1
            db.add(ReviewCall(id=self.id, job_id=job.id, unit_id=unit, kind=kind, stage=name,
                              started=int(time.time()), status="running", metrics=self.metrics))

    def poll(self, progress):
        self.metrics.update(sanitize(progress))
        with self.factory.begin() as db:
            live = db.get(ReviewJob, self.job.id)
            if live.claim != self.job.claim or live.status != "running":
                return "cancelled"
            if self.limits["max_seconds"] and time.monotonic() - self.start >= self.remaining:
                return "time_budget_exhausted"
            db.execute(update(ReviewCall).where(ReviewCall.id == self.id).values(metrics=self.metrics))
        return None

    def finish(self, error=None):
        elapsed = round(1000 * (time.monotonic() - self.start))
        with self.factory.begin() as db:
            live = db.get(ReviewJob, self.job.id)
            if live.claim != self.job.claim or live.status != "running":
                error = "cancelled"
            db.execute(update(ReviewCall).where(ReviewCall.id == self.id, ReviewCall.status == "running")
                       .values(status="failed" if error else "valid", error=error, metrics=self.metrics,
                               elapsed_ms=elapsed))


def public_call(row):
    return {k: getattr(row, k) for k in ("id", "unit_id", "stage", "kind", "started",
                                         "elapsed_ms", "status", "error", "metrics")}


def usage(db, key):
    stages, total = {}, Counter()
    for stage, status, kind, elapsed, data in db.execute(select(
            ReviewCall.stage, ReviewCall.status, ReviewCall.kind, ReviewCall.elapsed_ms, ReviewCall.metrics
    ).where(ReviewCall.job_id == key).execution_options(yield_per=250)):
        for stats in (total, stages.setdefault(stage, Counter())):
            stats.update(attempts=1, elapsed_ms=elapsed or 0)
            if data.get("attempt") == 1:
                stats["logical_requests"] += 1
                stats["first_pass"] += int(status == "committed")
            stats[status] += 1
            if status == "committed":
                stats["valid"] += 1
            stats[kind] += 1
            stats["cli_started"] += int(data.get("cli_started") is True)
            stats["usage_missing"] += int(not all(t in data for t in TOKENS[:2]))
            for k in (*TOKENS, "visible_chars", "prompt_bytes", "cli_ms"):
                if k in data:
                    stats[k] += data[k]
                    stats[k + "_samples"] += 1
            if "batch_size" in data:
                if kind == "request":
                    stats["submitted_issues"] += data["batch_size"]
                elif kind == "correction":
                    stats["correction_issues"] += data["batch_size"]
            if "peak_group_rss_bytes" in data:
                stats["peak_rss"] = max(stats["peak_rss"], data["peak_group_rss_bytes"])
    return {"total": total, "stages": stages, "limits": limits()}
