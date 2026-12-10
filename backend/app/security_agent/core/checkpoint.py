"""JSON-only native LangGraph checkpoint journal, scoped to one stage session."""
from copy import deepcopy
import json
from threading import RLock

from langgraph.checkpoint.base import BaseCheckpointSaver, CheckpointTuple

from .errors import AgentError


class SessionCheckpointer(BaseCheckpointSaver):
    def __init__(self, scope, journal=None):
        super().__init__()
        self.scope, self.lock = scope, RLock()
        self.journal = deepcopy(journal) if journal else {"schema_version": "1.0", "scope": scope, "records": []}
        if self.journal.get("scope") != scope or self.journal.get("schema_version") != "1.0":
            raise AgentError("checkpoint_scope_invalid")
        self._json(self.journal)

    @staticmethod
    def _json(value):
        try:
            return json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False))
        except (TypeError, ValueError):
            raise AgentError("checkpoint_not_json") from None

    def _scope(self, config):
        part = config.get("configurable", {})
        if part.get("thread_id") != self.scope or part.get("checkpoint_ns", ""):
            raise AgentError("checkpoint_scope_invalid")
        return part

    def get_tuple(self, config):
        with self.lock:
            requested = self._scope(config).get("checkpoint_id")
            records = self.journal["records"]
            record = next((item for item in reversed(records) if not requested or item["checkpoint"]["id"] == requested), None)
            if record is None:
                return None
            return CheckpointTuple(config={"configurable": {"thread_id": self.scope, "checkpoint_ns": "",
                "checkpoint_id": record["checkpoint"]["id"]}}, checkpoint=deepcopy(record["checkpoint"]),
                metadata=deepcopy(record["metadata"]), parent_config=None,
                pending_writes=[(item["task"], item["channel"], deepcopy(item["value"])) for item in record["writes"]])

    def put(self, config, checkpoint, metadata, new_versions):
        with self.lock:
            self._scope(config)
            value = self._json(checkpoint)
            self.journal["records"].append({"checkpoint": value, "metadata": self._json(metadata), "writes": []})
            self.journal["records"] = self.journal["records"][-2:]
            return {"configurable": {"thread_id": self.scope, "checkpoint_ns": "", "checkpoint_id": value["id"]}}

    def put_writes(self, config, writes, task_id, task_path=""):
        with self.lock:
            part = self._scope(config)
            record = next(item for item in self.journal["records"] if item["checkpoint"]["id"] == part["checkpoint_id"])
            for index, (channel, value) in enumerate(writes):
                key = [task_path, task_id, index, channel]
                record["writes"] = [item for item in record["writes"] if item["key"] != key]
                record["writes"].append({"key": key, "task": task_id, "channel": channel, "value": self._json(value)})

    def list(self, config, *, filter=None, before=None, limit=None):
        self._scope(config)
        boundary = before.get("configurable", {}).get("checkpoint_id") if before else None
        found = []
        for item in reversed(self.journal["records"]):
            identifier = item["checkpoint"]["id"]
            if boundary and identifier >= boundary:
                continue
            if filter and any(item["metadata"].get(key) != value for key, value in filter.items()):
                continue
            found.append(self.get_tuple({"configurable": {"thread_id": self.scope, "checkpoint_id": identifier}}))
        yield from found[:limit] if limit is not None else found

    def export(self):
        with self.lock:
            return self._json(self.journal)
