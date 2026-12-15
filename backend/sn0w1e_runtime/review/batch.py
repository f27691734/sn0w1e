"""Checkpointed review of redacted documents, one receipt per supplied finding."""

import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import Field

import probe
from governance import Monitor, failure_class
from protocol import Failure, decode
from workflow import ID as TASK_ID, atomic, exclusive, sync_dir

from .analysis import correction, parse, prompt, simulate
from .contracts import (
    Assessment,
    Batch,
    Book,
    Bundle,
    Hash,
    ID,
    LIMIT,
    Record,
    Review,
    encode,
    fingerprint,
    read,
)

FINISHED = {"assessed", "no_evidence", "invalid"}


def now():
    return datetime.now(timezone.utc).isoformat()


class Call(Record):
    session: str
    usage: dict[str, int]
    stats: dict[str, int | bool]


class Item(Record):
    id: ID
    status: Literal[
        "pending", "running", "correcting", "assessed", "no_evidence", "invalid", "blocked"
    ] = "pending"
    issue: ID | None = None
    assessment: Assessment | None = None
    calls: list[Call] = Field(default_factory=list, max_length=6)
    retries: list[ID] = Field(default_factory=list, max_length=2)


class Progress(Record):
    task: ID
    key: Hash
    updated: str
    items: list[Item]

    def check(self, task, bundle):
        if self.task != task or self.key != bundle.key:
            raise Failure("wrong_checkpoint")
        if [i.id for i in self.items] != [f.id for f in bundle.batch.findings]:
            raise Failure("finding_set_changed")
        sessions = {}
        for f, item in zip(bundle.batch.findings, self.items, strict=True):
            if item.status == "no_evidence" and f.evidence:
                raise Failure("evidence_omitted")
            if (item.status == "assessed") != bool(item.assessment):
                raise Failure("assessment_missing_or_misplaced")
            if item.assessment:
                item.assessment.check(f)
                if not bundle.simulation and not item.calls:
                    raise Failure("missing_receipt")
            if item.status == "correcting" and not (item.calls and item.issue):
                raise Failure("missing_correction")
            if item.calls and bundle.simulation:
                raise Failure("simulation_mismatch")
            for call in item.calls:
                if call.stats.get("exit_code") != 0 or call.stats.get("group_released") is not True:
                    raise Failure("process_incomplete")
                if sessions.setdefault(str(UUID(call.session)), item.id) != item.id:
                    raise Failure("session_collision")


def store(path, obj):
    data = obj.model_dump()
    atomic(path, encode({"sha256": fingerprint(data), "data": data}))


def restore(path, cls):
    wrapped = decode(read(path, 8 * LIMIT))
    if set(wrapped) != {"sha256", "data"} or fingerprint(wrapped["data"]) != wrapped["sha256"]:
        raise Failure("damaged_record")
    return cls.model_validate(wrapped["data"])


def initialize(root, task, raw, simulation=False, book=None):
    if not TASK_ID.fullmatch(task):
        raise Failure("invalid_task_id")
    if len(raw) > LIMIT:
        raise Failure("batch_too_large")
    data = decode(raw.decode("utf-8-sig"))
    if data.get("redacted") is not True:
        raise Failure("redacted_input_required")
    bundle = Bundle(
        batch=Batch.model_validate(data), knowledge=book or Book.load(), simulation=simulation
    )
    return create_job(root, task, bundle, Job)


def create_job(root, task, bundle, job_type):
    if not TASK_ID.fullmatch(task):
        raise Failure("invalid_task_id")
    with exclusive(root):
        dest = root / task
        if dest.is_symlink() or dest.exists() or (root / ".archive" / task).exists():
            raise Failure("task_exists")
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            temp = Path(tmp)
            folder = temp / "job"
            folder.mkdir(mode=0o700)
            store(folder / job_type.filename, bundle)
            state = job_type.progress_type(
                task=task,
                key=bundle.key,
                updated=now(),
                items=[job_type.item_type(id=f.id) for f in bundle.batch.findings],
            )
            store(folder / "progress.json", state)
            folder.rename(dest)
            sync_dir(root)
    return dict(
        task=task,
        status="ready",
        simulation=bundle.simulation,
        total=len(state.items),
        knowledge=bundle.knowledge.version,
        bundle=bundle.key,
    )


class Runner(Monitor):
    def send(self, index, text, session):
        self.check()
        return probe.exchange(
            self.folder / "workspaces" / str(index),
            self.install,
            None,
            f"item_{index}",
            text,
            self.help,
            session,
            self,
        )


class Job:
    filename = "bundle.json"
    bundle_type = Bundle
    progress_type = Progress
    item_type = Item
    prompt = staticmethod(prompt)
    correction = staticmethod(correction)
    parse = staticmethod(parse)
    simulate = staticmethod(simulate)

    def __init__(self, folder, task):
        if not TASK_ID.fullmatch(task) or folder.is_symlink() or not folder.is_dir():
            raise Failure("invalid_task")
        self.folder = folder
        self.task = task
        self.bundle = restore(folder / self.filename, self.bundle_type)
        self.reload()

    def reload(self):
        self.progress = restore(self.folder / "progress.json", self.progress_type)
        self.progress.check(self.task, self.bundle)

    def save(self):
        self.progress.updated = now()
        self.progress.check(self.task, self.bundle)
        store(self.folder / "progress.json", self.progress)

    def summary(self):
        items = self.progress.items
        done = sum(i.status in FINISHED for i in items)
        invalid = sum(i.status == "invalid" for i in items)
        active = next((i for i in items if i.status not in FINISHED), None)
        if active:
            status = {
                "pending": "ready",
                "running": "running",
                "blocked": "blocked",
                "correcting": "correcting",
            }[active.status]
            if status == "running":
                try:
                    with exclusive(self.folder):
                        status = "uncertain"
                except Failure as exc:
                    if str(exc) != "runner_busy":
                        raise
        else:
            status = "partial" if invalid else "completed"
        calls = [c for item in items for c in item.calls]
        data = dict(
            task=self.task,
            status=status,
            simulation=self.bundle.simulation,
            knowledge=self.bundle.knowledge.version,
            updated=self.progress.updated,
            total=len(items),
            processed=done,
            assessed=sum(i.status == "assessed" for i in items),
            no_evidence=sum(i.status == "no_evidence" for i in items),
            invalid=invalid,
            current=active.id if active else None,
            reason=active.issue if active else None,
            retries=sum(len(i.retries) for i in items),
            calls=len(calls),
            usage_reported=sum(bool(c.usage) for c in calls),
            tokens={
                k: sum(c.usage.get(k, 0) for c in calls)
                for k in sorted(set().union(*(c.usage.keys() for c in calls)))
            },
            elapsed_ms=sum(c.stats.get("elapsed_ms", 0) for c in calls),
            cpu_ms=sum(c.stats.get("cpu_ms", 0) for c in calls),
            peak_rss_bytes=max((c.stats.get("peak_group_rss_bytes", 0) for c in calls), default=0),
        )
        for name in ("activity", "metrics", "budget"):
            p = self.folder / (name + ".json")
            if p.exists():
                data[name] = decode(read(p, 8192))
        activity = data.get("activity", {})
        if activity.get("event") == "stopped" and not data["reason"]:
            data["reason"] = activity["reason"]
        if data["reason"]:
            data["failure_class"] = failure_class(data["reason"])
        data["invalid_items"] = [
            {"id": i.id, "reason": i.issue} for i in items if i.status == "invalid"
        ]
        return data

    def _retry(self, target):
        item = next((i for i in self.progress.items if i.id == target), None)
        if not item or item.status not in ("invalid", "blocked", "running"):
            raise Failure("retry_not_applicable")
        if any(
            i is not item and i.status in ("blocked", "running", "correcting")
            for i in self.progress.items
        ):
            raise Failure("other_item_unresolved")
        if len(item.retries) >= 2:
            raise Failure("retry_limit")
        if (
            failure_class(item.issue) == "policy_or_configuration"
            or item.issue == "session_collision"
        ):
            raise Failure("retry_forbidden")
        item.retries.append(item.issue or "uncertain")
        item.status = "pending"
        item.issue = None
        self.save()

    def execute(self, runner, *, step=False, retry=None, simulation=False):
        with exclusive(self.folder):
            self.reload()
            if self.bundle.simulation != simulation:
                raise Failure("mode_mismatch")
            if retry:
                self._retry(retry)
            prepared = False
            try:
                for index, (f, item) in enumerate(
                    zip(self.bundle.batch.findings, self.progress.items, strict=True), 1
                ):
                    if item.status in FINISHED:
                        continue
                    if item.status in ("blocked", "running"):
                        raise Failure("unconfirmed_call_no_replay")
                    if not f.evidence:
                        item.status = "no_evidence"
                    elif simulation:
                        item.assessment = self.simulate(f)
                        item.status = "assessed"
                    else:
                        if not prepared:
                            runner.prepare()
                            prepared = True
                        self._assess(f, item, index, runner)
                    self.save()
                    runner.log("item_saved", index=index, status=item.status, issue=item.issue)
                    if step:
                        break
            except Exception as exc:
                code = str(exc) if isinstance(exc, Failure) else "runtime_error"
                runner.log("stopped", reason=code, failure_class=failure_class(code))
                raise
            finally:
                runner.finish_budget()
            runner.log(
                "checkpoint", processed=sum(i.status in FINISHED for i in self.progress.items)
            )
            return self.summary()

    def _assess(self, f, item, index, runner):
        while True:
            correcting = item.status == "correcting"
            sid = item.calls[-1].session if correcting else None
            text = (self.correction(item.issue, f) if correcting
                    else self.prompt(self.bundle.knowledge, f))
            runner.before_stage(f"item_{index}")
            item.status = "running"
            self.save()
            try:
                response = runner.send(index, text, sid)
                record = Call.model_validate(
                    {k: response[k] for k in ("session", "stats", "usage")}
                )
                if sid and record.session != sid:
                    raise Failure("resume_id_mismatch")
                if not sid and any(
                    c.session == record.session for i in self.progress.items for c in i.calls
                ):
                    raise Failure("session_collision")
                if (
                    record.stats.get("group_released") is not True
                    or record.stats.get("exit_code") != 0
                ):
                    raise Failure("process_incomplete")
                item.calls.append(record)
                try:
                    item.assessment = self.parse(response["answer"], f)
                except Failure as exc:
                    item.issue = str(exc)
                    item.status = "invalid" if correcting else "correcting"
                    self.save()
                    runner.log(
                        "contract_rejected",
                        index=index,
                        reason=item.issue,
                        correcting=not correcting,
                    )
                    if correcting:
                        return
                    continue
                item.issue = None
                item.status = "assessed"
                return
            except Exception as exc:
                item.status = "blocked"
                item.issue = str(exc) if isinstance(exc, Failure) else "runtime_error"
                self.save()
                raise

    def reviews(self, directory):
        path = directory / (self.task + ".json")
        if path.is_symlink():
            raise Failure("unsafe_review")
        if not path.exists():
            return []
        history = restore(path, Ledger).entries
        items = {item.id: item for item in self.progress.items}
        for r in history:
            item = items.get(r.finding)
            if (
                r.bundle != self.bundle.key
                or not item
                or r.result != fingerprint(item.model_dump())
            ):
                raise Failure("review_record_mismatch")
        return history

    def decide(self, directory, finding, verdict, reviewer, note):
        with exclusive(self.folder):
            self.reload()
            item = next((i for i in self.progress.items if i.id == finding), None)
            if not item or item.status not in ("assessed", "no_evidence"):
                raise Failure("not_reviewable")
            if self.bundle.simulation:
                raise Failure("simulation_not_reviewable")
            if item.status == "no_evidence" and verdict in ("confirmed", "false_positive"):
                raise Failure("missing_evidence")
            row = Review(
                finding=finding,
                verdict=verdict,
                reviewer=reviewer,
                note=note,
                at=now(),
                bundle=self.bundle.key,
                result=fingerprint(item.model_dump()),
            )
            ledger = Ledger(entries=self.reviews(directory) + [row])
            store(directory / (self.task + ".json"), ledger)
            return dict(
                task=self.task, finding=finding, verdict=verdict, revision=len(ledger.entries)
            )


class Ledger(Record):
    entries: list[Review] = Field(max_length=2000)
