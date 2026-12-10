"""Explicit R1 allowlist. No general repository or Context gateway is injected."""
from uuid import uuid4

from ..contracts import EventDetail, EventKind
from ..errors import V2Error
from .contracts import GitCommitMetadata, GitInventory, RepositoryMetadata


class ReconTools:
    ALLOWED = frozenset({"repository_metadata", "git_inventory", "git_commit"})

    def __init__(self, metadata, git, emit):
        self.metadata, self.git, self.emit = metadata, git, emit
        self.git_factory = None

    def call(self, name, argument):
        if name not in self.ALLOWED:
            raise V2Error("recon_tool_forbidden")
        identifier = uuid4()
        target = str(argument) if argument is not None else None
        self.emit(EventKind.requested, EventDetail(operation=name, operation_id=identifier, target_id=target))
        try:
            if name == "repository_metadata":
                output = RepositoryMetadata.model_validate(self.metadata.collect(argument))
            else:
                if self.git is None:
                    if self.git_factory is None:
                        raise V2Error("git_source_unavailable")
                    self.git = self.git_factory()
                output = (GitInventory.model_validate(self.git.freeze()) if name == "git_inventory"
                          else GitCommitMetadata.model_validate(self.git.inspect(argument)))
            self.emit(EventKind.returned, EventDetail(operation=name, operation_id=identifier, target_id=target))
            return output
        except Exception as exc:
            code = exc.code if isinstance(exc, V2Error) else "recon_gateway_failed"
            self.emit(EventKind.gateway_failed, EventDetail(operation=name, operation_id=identifier, target_id=target, error_code=code))
            raise V2Error(code) from None
