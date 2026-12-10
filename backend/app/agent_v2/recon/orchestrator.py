from typing import TypedDict
from uuid import uuid4

from langgraph.graph import END, START, StateGraph
from sqlalchemy import insert

from ..errors import V2Error
from ..models import GitCommitRecord, GitHistory
from .contracts import ReconState
from .profile import store_metadata


class ReconGraphState(TypedDict):
    state: ReconState


class ReconOrchestrator:
    """Fresh R1 metadata graph. Does not inherit or invoke the R0/V1 graphs."""
    def __init__(self, session, tools, git_factory):
        self.session, self.tools, self.git_factory = session, tools, git_factory

    def metadata(self, graph):
        state = ReconState.model_validate(graph["state"])
        metadata = self.tools.call("repository_metadata", state.request.snapshot_id)
        if metadata.snapshot.snapshot_id != state.request.snapshot_id or metadata.snapshot.sha256 != state.snapshot_sha256:
            raise V2Error("metadata_snapshot_scope_invalid")
        store_metadata(self.session, state, metadata)
        return {"state": state}

    def history(self, graph):
        state = ReconState.model_validate(graph["state"])
        identifier = str(uuid4())
        source_id = state.request.git_source_id
        inventory, limitations, count, status = {}, [], 0, "unavailable"
        if source_id is None:
            limitations = ["no_registered_git_source"]
        else:
            try:
                self.tools.git_factory = lambda: self.git_factory(source_id, state.snapshot_sha256)
                frozen = self.tools.call("git_inventory", None)
                if frozen.source_id != source_id:
                    raise V2Error("git_source_scope_invalid")
                inventory = frozen.model_dump(mode="json", exclude={"commit_ids"})
                count, status = len(frozen.commit_ids), "running"
                self.session.add(GitHistory(id=identifier, run_id=str(state.run_id), source_id=source_id,
                    status=status, inventory=inventory, planned=count, limitations=limitations))
                self.session.flush()
                for offset in range(0, count, 1000):
                    self.session.execute(insert(GitCommitRecord), [
                        {"history_id": identifier, "oid": oid, "status": "pending"}
                        for oid in frozen.commit_ids[offset:offset + 1000]])
                self.session.flush()
                return {"state": state}
            except V2Error as exc:
                limitations, status = [exc.code], "incomplete"
        self.session.add(GitHistory(id=identifier, run_id=str(state.run_id), source_id=source_id,
            status=status, inventory=inventory, planned=count, limitations=limitations))
        self.session.flush()
        return {"state": state}

    def initialize(self, state):
        graph = StateGraph(ReconGraphState)
        graph.add_node("collect_metadata", self.metadata)
        graph.add_node("freeze_git_history", self.history)
        graph.add_edge(START, "collect_metadata")
        graph.add_edge("collect_metadata", "freeze_git_history")
        graph.add_edge("freeze_git_history", END)
        result = graph.compile().invoke({"state": state}, config={"recursion_limit": 6})
        return ReconState.model_validate(result["state"])
