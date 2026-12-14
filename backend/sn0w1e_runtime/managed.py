"""R2 lifecycle. Only an explicit retry can replay an unconfirmed turn."""
import json
import os
import shutil
from datetime import datetime, timezone

from governance import failure_class
from protocol import Failure, decode
from workflow import Workflow, exclusive, sync_dir, atomic


class Managed(Workflow):
    def recover(self, state, action, runtime):
        if action != "retry":
            raise Failure("unconfirmed_call_no_replay")
        last = state["events"][-1]
        if failure_class(last.get("reason")) == "policy_or_configuration":
            raise Failure("retry_forbidden")
        history = state.setdefault("recovery", [])
        if len(history) >= 2:
            raise Failure("retry_limit")
        start = 1 + len(state["receipts"]) * 2
        history.append(state["events"][start:])
        state["events"] = state["events"][:start]
        state["status"] = "ready"
        atomic(self.path, json.dumps(state).encode())
        runtime.log("manual_retry", attempt=len(history))
        return state

    def report(self):
        report = self.status()
        events = report.pop("events")
        state = self.inspect()
        if state["events"] != events:
            return self.report()
        reason = events[-1].get("reason")
        report.update(last_event=events[-1]["at"], stage=events[-1].get("stage"),
                      retries=len(state.get("recovery", [])))
        if reason:
            report.update(reason=reason, failure_class=failure_class(reason))
        stats = [r["stats"] for r in state["receipts"]]
        usage = [r["usage"] for r in state["receipts"]]
        report["committed"] = dict(
            calls=len(stats), usage_reported=sum(bool(u) for u in usage),
            elapsed_ms=sum(s.get("elapsed_ms", 0) for s in stats),
            cpu_ms=sum(s.get("cpu_ms", 0) for s in stats),
            peak_rss_bytes=max((s.get("peak_group_rss_bytes", 0) for s in stats), default=0),
            tokens={k: sum(u.get(k, 0) for u in usage) for k in sorted(set().union(*usage))})
        for key in ("activity", "metrics", "budget"):
            path = self.folder / (key + ".json")
            if path.is_file() and not path.is_symlink():
                report[key] = decode(path.read_bytes())
        activity = report.get("activity", {})
        if activity.get("event") == "stopped" and report["status"] == "ready":
            report["reason"] = activity["reason"]
            report["failure_class"] = activity["failure_class"]
        if "budget" in report:
            budget = report.pop("budget")
            report["active_seconds"] = round(budget["used"] + max(
                0, datetime.now(timezone.utc).timestamp() - budget.get("since", float("inf"))), 2)
        if report["status"] == "running":
            start = datetime.fromisoformat(report["last_event"])
            report["stage_seconds"] = round((datetime.now(timezone.utc)-start).total_seconds(), 1)
        return report

    def maintain(self, archive=False):
        with exclusive(self.root):
            state = self.inspect()
            if state["status"] != "completed":
                raise Failure("completed_only")
            self.materialize(state, False)
            if archive:
                dest = self.root / ".archive"
                dest.mkdir(mode=0o700, exist_ok=True)
                if dest.is_symlink() or (dest / self.task).exists():
                    raise Failure("unsafe_archive")
                self.folder.rename(dest / self.task)
                sync_dir(dest)
                sync_dir(self.root)
                return dict(task=self.task, status="archived")
            tmp = self.folder / "tmp"
            if tmp.exists():
                if tmp.is_symlink() or os.path.ismount(tmp):
                    raise Failure("unsafe_tmp")
                shutil.rmtree(tmp)
            return dict(task=self.task, status="tmp_cleaned")
