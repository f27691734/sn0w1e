"""Native LangGraph saver, atomically persisted inside a fenced task checkpoint.

Graph channels are JSON LastValue objects only (no pickle or DeltaChannel).
Writes stay in a thread-safe memory buffer during a lease step; the Task Manager
commits buffer + outputs together only if ownership/generation is still valid.
Retains two full checkpoints, not arbitrary historical time travel.
"""
from copy import deepcopy
from threading import RLock

from langgraph.checkpoint.base import BaseCheckpointSaver, CheckpointTuple

from ..errors import V2Error


class TaskGraphSaver(BaseCheckpointSaver):
    def __init__(self, task_id, data=None):
        super().__init__()
        self.task_id, self.data, self.lock = str(task_id), deepcopy(data or {}), RLock()

    def _config(self, config):
        part = config.get("configurable", {})
        if part.get("thread_id") != self.task_id or part.get("checkpoint_ns", ""):
            raise V2Error("checkpoint_thread_scope_invalid")
        return part

    def get_tuple(self, config):
        with self.lock:
            part = self._config(config)
            identifier = part.get("checkpoint_id") or self.data.get("latest")
            row = self.data.get("items", {}).get(identifier)
            if row is None:
                return None
            return CheckpointTuple(config={"configurable": {"thread_id": self.task_id, "checkpoint_ns": "", "checkpoint_id": identifier}},
                checkpoint=deepcopy(row["checkpoint"]), metadata=deepcopy(row["metadata"]), parent_config=None,
                pending_writes=[tuple(item) for _, item in sorted(row.get("writes", {}).items())])

    def put(self, config, checkpoint, metadata, new_versions):
        with self.lock:
            self._config(config)
            identifier = checkpoint["id"]
            items = self.data.setdefault("items", {})
            items[identifier] = {"checkpoint": deepcopy(checkpoint), "metadata": deepcopy(metadata), "writes": {}}
            self.data["latest"] = identifier
            for old in sorted(items)[:-2]:
                del items[old]
            return {"configurable": {"thread_id": self.task_id, "checkpoint_ns": "", "checkpoint_id": identifier}}

    def put_writes(self, config, writes, task_id, task_path=""):
        with self.lock:
            part = self._config(config)
            row = self.data["items"][part["checkpoint_id"]]
            for index, (channel, value) in enumerate(writes):
                row["writes"][f"{task_path}:{task_id}:{index:05d}"] = [task_id, channel, deepcopy(value)]

    def list(self, config, *, filter=None, before=None, limit=None):
        with self.lock:
            self._config(config)
            identifiers = sorted(self.data.get("items", {}), reverse=True)
            if before:
                boundary = before.get("configurable", {}).get("checkpoint_id", "")
                identifiers = [item for item in identifiers if item < boundary]
            rows = [self.get_tuple({"configurable": {"thread_id": self.task_id, "checkpoint_id": identifier}}) for identifier in identifiers]
            rows = [row for row in rows if not filter or all(row.metadata.get(k) == v for k, v in filter.items())]
            yield from rows[:limit] if limit is not None else rows

    def export(self):
        with self.lock:
            return deepcopy(self.data)
