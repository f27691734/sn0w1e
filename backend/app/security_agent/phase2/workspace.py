"""Evidence-bound threat hypotheses and exhaustive interface assessment ledger."""

import json
import re
from uuid import UUID, uuid4, uuid5

from ..artifacts.contracts import ArtifactContractError, ValidationIssue
from ..artifacts.references import ReferenceResolver
from ..core.errors import AgentError
from ..evidence.store import DocumentStore, MetadataEvidenceStore, digest
from ..gateways.threat_gateway import ThreatGateway
from .contracts import (
    PublishedThreatModel,
    Statement,
    SurfaceBatchResult,
    ThreatContext,
    ThreatInput,
    ThreatState,
    ThreatTask,
)

FORBIDDEN = re.compile(
    r"已确认漏洞|确认(?:存在|发现).{0,12}漏洞|(?:confirmed|exploitable) vulnerability|CVSS:3\.[01]/",
    re.I,
)


def located_statements(value, path=""):
    if isinstance(value, Statement):
        yield path, value
    elif hasattr(type(value), "model_fields"):
        for name in type(value).model_fields:
            yield from located_statements(getattr(value, name), f"{path}.{name}".strip("."))
    elif isinstance(value, (tuple, list)):
        for index, item in enumerate(value):
            yield from located_statements(item, f"{path}.{index}".strip("."))


def statements(value):
    for _, item in located_statements(value):
        yield item


def checked_field(path, function, *args):
    """Report only server-defined field paths, never evidence IDs or source text."""
    try:
        return function(*args)
    except AgentError as exc:
        if exc.code in {"artifact_code_path_unverified", "artifact_code_location_unverified",
                        "evidence_not_disclosed", "artifact_reference_syntax_invalid"}:
            exc.validation_errors = ({"path": path, "type": exc.code},)
            exc.tool_guidance = (f"{path} 未通过来源校验（{exc.code}）。不能猜测或补造引用。",)
        raise


class ThreatWorkspace:
    def __init__(self, artifacts, loader):
        self.artifacts, self.loader = artifacts, loader
        self.operation, self.work = artifacts.operation, artifacts.work
        self.documents = DocumentStore(artifacts.store)
        self.state = ThreatState.model_validate(self.work.threat_state or {})
        self._inputs = None
        artifacts.evidence_verifier = lambda identifier: self.evidence.verified(
            identifier, self.state.main_evidence_ids
        )

    def update(self, **values):
        self.state = ThreatState.model_validate({**self.state.model_dump(), **values})

    def prepare(self):
        if self.state.input_ref:
            self.inputs()
            return
        inputs = ThreatGateway(
            self.artifacts.session, self.artifacts.store, self.operation, self.loader
        ).collect()
        if (
            inputs.upstream_manifest_id,
        ) != self.artifacts.execution.upstream_manifest_ids:
            raise AgentError("threat_upstream_mismatch")
        ref = self.documents.write(
            self.operation.operation_id, "phase2-input", inputs.model_dump(mode="json")
        )
        tasks, batch, size = [], [], 0
        for item in inputs.interfaces:
            encoded = len(item.model_dump_json().encode())
            if batch and (len(batch) >= 8 or size + encoded > 6000):
                tasks.append(self.new_task(batch))
                batch, size = [], 0
            batch.append(item.interface_id)
            size += encoded
        if batch:
            tasks.append(self.new_task(batch))
        self._inputs = inputs
        self.update(
            input_ref=ref,
            upstream_manifest_id=inputs.upstream_manifest_id,
            tasks=tuple(tasks),
        )

    def new_task(self, batch):
        return ThreatTask(
            id=uuid5(
                self.operation.operation_id, "threat:" + ":".join(map(str, batch))
            ),
            session_id=uuid4(),
            interface_ids=tuple(batch),
        )

    def inputs(self):
        if self._inputs is None:
            if self.state.input_ref is None:
                raise AgentError("threat_input_missing")
            value = ThreatInput.model_validate(
                self.documents.read(
                    self.operation.operation_id, "phase2-input", self.state.input_ref
                )
            )
            op = self.operation
            if (
                value.operation_id,
                value.snapshot_id,
                value.snapshot_sha256,
                value.upstream_manifest_id,
            ) != (
                op.operation_id,
                op.snapshot_id,
                op.snapshot_sha256,
                self.state.upstream_manifest_id,
            ):
                raise AgentError("threat_input_scope_invalid")
            self._inputs = value
        return self._inputs

    @property
    def evidence(self):
        return MetadataEvidenceStore(self.operation, self.inputs().evidence)

    def task_update(self, task, **values):
        current = next(row for row in self.state.tasks if row.id == task.id)
        updated = ThreatTask.model_validate({**current.model_dump(), **values})
        self.update(
            tasks=tuple(
                updated if row.id == task.id else row for row in self.state.tasks
            )
        )
        return updated

    def active_task(self):
        return next(
            (row for row in self.state.tasks if row.status in {"pending", "running"}),
            None,
        )

    def validate_statements(self, value, disclosed):
        entries = tuple(located_statements(value))
        for path, item in entries:
            if FORBIDDEN.search(item.text):
                raise AgentError("threat_vulnerability_conclusion_denied")
            for index, identifier in enumerate(item.evidence_ids):
                checked_field(f"{path}.evidence_ids.{index}", self.evidence.verified, identifier, disclosed)
            # Detect model-invented code paths and declaration line locations.
            links = "".join(
                f" [元数据](evidence://{identifier})"
                for identifier in item.evidence_ids
            )
            resolver = ReferenceResolver(
                self.operation,
                self.artifacts.execution,
                self.artifacts.upstream,
                lambda identifier: self.evidence.verified(identifier, disclosed),
            )
            checked_field(f"{path}.text", resolver.check, item.text + links)

        # Free-text fields outside Statement cannot smuggle unverified paths,
        # locations or a confirmed-vulnerability assertion either.
        serialized = json.dumps(
            value.model_dump(mode="json")
            if hasattr(value, "model_dump")
            else [
                row.model_dump(mode="json") if hasattr(row, "model_dump") else str(row)
                for row in value
            ],
            ensure_ascii=False,
        )
        if FORBIDDEN.search(serialized):
            raise AgentError("threat_vulnerability_conclusion_denied")
        all_ids = {identifier for _, item in entries for identifier in item.evidence_ids}
        resolver = ReferenceResolver(
            self.operation,
            self.artifacts.execution,
            self.artifacts.upstream,
            lambda identifier: self.evidence.verified(identifier, disclosed),
        )
        checked_field("submission", resolver.check,
            serialized
            + "".join(f" [元数据](evidence://{identifier})" for identifier in all_ids)
        )

    def accept_context(self, context):
        if self.state.context:
            raise AgentError("threat_context_already_frozen")
        if set(self.artifacts.upstream) != set(
            map(str, self.artifacts.execution.disclosed_upstream)
        ):
            raise AgentError("threat_upstream_not_read")
        context = ThreatContext.model_validate(context)
        self.validate_statements(context, self.state.main_evidence_ids)
        components = {UUID(row["component_id"]) for row in self.inputs().components}
        interfaces = {row.interface_id for row in self.inputs().interfaces}
        groups = (
            context.attackers,
            context.boundaries,
            context.sensitive_operations,
            context.controls,
        )
        for group in groups:
            if len({row.key for row in group}) != len(group):
                raise AgentError("threat_duplicate_key")
        controls = {row.key for row in context.controls}
        for row in context.attackers:
            if not set(row.accessible_interface_ids) <= interfaces:
                raise AgentError("threat_interface_not_authorized")
        for row in (
            *context.boundaries,
            *context.sensitive_operations,
            *context.controls,
        ):
            component = getattr(row, "target_component_id", None) or row.component_id
            if component not in components:
                raise AgentError("threat_component_not_authorized")
            if not set(getattr(row, "control_keys", ())) <= controls:
                raise AgentError("threat_control_not_authorized")
        for row in context.sensitive_operations:
            if not set(row.declared_entry_ids) <= interfaces:
                raise AgentError("threat_interface_not_authorized")
        for row in context.controls:
            for identifier in row.registration_metadata:
                evidence = self.evidence.get(identifier)
                if (
                    identifier not in self.state.main_evidence_ids
                    or evidence.kind
                    not in {
                        "interface_declaration",
                        "configuration_declaration",
                        "dependency_metadata",
                        "import_metadata",
                    }
                ):
                    raise AgentError("threat_control_registration_unverified")
            if (
                row.effectiveness_status == "registered"
                and not row.registration_metadata
            ):
                raise AgentError("threat_control_registration_unverified")
        self.update(
            context=context,
            context_version=uuid4(),
            context_sha256=digest(context.model_dump(mode="json")),
        )

    def context_records(self):
        if not self.state.context:
            raise AgentError("threat_context_missing")
        if (
            digest(self.state.context.model_dump(mode="json"))
            != self.state.context_sha256
        ):
            raise AgentError("threat_context_integrity_failed")
        rows = []
        for group in ("attackers", "boundaries", "sensitive_operations", "controls"):
            rows.extend(
                {"group": group, "value": row.model_dump(mode="json")}
                for row in getattr(self.state.context, group)
            )
        rows.extend(
            {"group": "unknowns", "value": value}
            for value in self.state.context.unknowns
        )
        return rows

    def accept_task(self, task, value):
        result = SurfaceBatchResult.model_validate(value)
        current = next(row for row in self.state.tasks if row.id == task.id)
        op = self.operation
        if (
            result.operation_id,
            result.session_id,
            result.task_id,
            result.context_version,
            result.simulation,
        ) != (
            op.operation_id,
            task.session_id,
            task.id,
            self.state.context_version,
            op.identity.simulation,
        ):
            raise AgentError("threat_task_scope_invalid")
        if not current.context_read or set(current.delivered_interface_ids) != set(
            task.interface_ids
        ):
            raise AgentError("threat_task_inputs_not_read")
        if len(result.surfaces) != len(task.interface_ids) or {
            row.interface_id for row in result.surfaces
        } != set(task.interface_ids):
            raise AgentError("threat_interface_coverage_incomplete")
        context = self.state.context
        keys = {
            name: {row.key for row in getattr(context, name)}
            for name in ("attackers", "boundaries", "sensitive_operations", "controls")
        }
        interfaces = {row.interface_id: row for row in self.inputs().interfaces}
        for surface in result.surfaces:
            declaration = interfaces[surface.interface_id]
            if (
                surface.component_id != declaration.component_id
                or declaration.evidence_id not in surface.assessment.evidence_ids
            ):
                raise AgentError("threat_surface_evidence_mismatch")
            for attr, group in (
                ("attacker_keys", "attackers"),
                ("boundary_keys", "boundaries"),
                ("sensitive_operation_keys", "sensitive_operations"),
                ("control_keys", "controls"),
            ):
                if not set(getattr(surface, attr)) <= keys[group]:
                    raise AgentError("threat_context_reference_invalid")
            for source in surface.input_sources:
                if source.source_component_id is not None and str(
                    source.source_component_id
                ) not in {row["component_id"] for row in self.inputs().components}:
                    raise AgentError("threat_component_not_authorized")
            if len({row.key for row in surface.input_sources}) != len(
                surface.input_sources
            ):
                raise AgentError("threat_duplicate_input_key")
        surfaces = {row.interface_id: row for row in result.surfaces}
        if len({row.key for row in result.scenarios}) != len(result.scenarios):
            raise AgentError("threat_duplicate_scenario")
        for scenario in result.scenarios:
            surface = surfaces.get(scenario.entry_interface_id)
            if (
                surface is None
                or scenario.attacker_key not in surface.attacker_keys
                or scenario.boundary_key not in surface.boundary_keys
                or scenario.sensitive_operation_key
                not in surface.sensitive_operation_keys
                or scenario.controlled_input_key
                not in {row.key for row in surface.input_sources}
                or scenario.target_component_id != surface.component_id
                or not set(scenario.control_keys) <= set(surface.control_keys)
            ):
                raise AgentError("threat_scenario_chain_invalid")
        self.validate_statements(result, current.delivered_evidence_ids)
        self.task_update(task, status="complete", result=result, error_code=None)
        self.update(task_checkpoint={})

    def result_records(self):
        records = []
        for task in self.state.tasks:
            if task.result:
                records.extend(
                    {
                        "task_id": str(task.id),
                        "group": "surfaces",
                        "value": row.model_dump(mode="json"),
                    }
                    for row in task.result.surfaces
                )
                records.extend(
                    {
                        "task_id": str(task.id),
                        "group": "scenarios",
                        "value": row.model_dump(mode="json"),
                    }
                    for row in task.result.scenarios
                )
                records.append(
                    {
                        "task_id": str(task.id),
                        "group": "unknowns",
                        "value": list(task.result.unknowns),
                    }
                )
        return records

    def publish_model(self):
        if self.state.model_ref:
            return self.published_model()
        if not self.state.context or any(
            row.status != "complete" for row in self.state.tasks
        ):
            raise AgentError("threat_tasks_incomplete")
        self.context_records()
        if set(self.state.result_indexes) != set(range(len(self.result_records()))):
            raise AgentError("threat_task_results_not_read")
        surfaces = tuple(
            row for task in self.state.tasks for row in task.result.surfaces
        )
        scenarios = tuple(
            row for task in self.state.tasks for row in task.result.scenarios
        )
        if len(surfaces) != len(self.inputs().interfaces) or {
            row.interface_id for row in surfaces
        } != {row.interface_id for row in self.inputs().interfaces}:
            raise AgentError("threat_interface_coverage_incomplete")
        if len({row.key for row in scenarios}) != len(scenarios):
            raise AgentError("threat_duplicate_scenario")
        evidence_ids = {
            identifier
            for item in statements((self.state.context, surfaces, scenarios))
            for identifier in item.evidence_ids
        }
        self.validate_statements(
            (self.state.context, surfaces, scenarios), self.state.main_evidence_ids
        )
        identifiers = {}
        for group in ("attackers", "boundaries", "sensitive_operations", "controls"):
            for row in getattr(self.state.context, group):
                identifiers[group + ":" + row.key] = uuid5(
                    self.state.context_version, group + ":" + row.key
                )
        for surface in surfaces:
            surface_key = "surface:" + str(surface.interface_id)
            identifiers[surface_key] = uuid5(self.state.context_version, surface_key)
            for source in surface.input_sources:
                key = "input:" + str(surface.interface_id) + ":" + source.key
                identifiers[key] = uuid5(self.state.context_version, key)
        for scenario in scenarios:
            identifiers["scenario:" + scenario.key] = uuid5(
                self.state.context_version, "scenario:" + scenario.key
            )
        model = PublishedThreatModel(
            version_id=uuid4(),
            operation_id=self.operation.operation_id,
            snapshot_id=self.operation.snapshot_id,
            snapshot_sha256=self.operation.snapshot_sha256,
            upstream_manifest_id=self.state.upstream_manifest_id,
            input_sha256=self.state.input_ref.sha256,
            context_version=self.state.context_version,
            context=self.state.context,
            surfaces=surfaces,
            scenarios=scenarios,
            entity_ids=identifiers,
            unknowns=tuple(
                dict.fromkeys(
                    (
                        *self.state.context.unknowns,
                        *(s for t in self.state.tasks for s in t.result.unknowns),
                    )
                )
            ),
            evidence_ids=tuple(sorted(evidence_ids, key=str)),
            interface_count=len(surfaces),
            simulation=self.operation.identity.simulation,
        )
        self.update(
            model_ref=self.documents.write(
                self.operation.operation_id,
                "threat-model",
                model.model_dump(mode="json"),
            )
        )
        return model

    def published_model(self):
        if not self.state.model_ref:
            raise AgentError("threat_model_not_published")
        model = PublishedThreatModel.model_validate(
            self.documents.read(
                self.operation.operation_id, "threat-model", self.state.model_ref
            )
        )
        if (
            model.operation_id,
            model.snapshot_id,
            model.snapshot_sha256,
            model.input_sha256,
            model.context_version,
            model.simulation,
        ) != (
            self.operation.operation_id,
            self.operation.snapshot_id,
            self.operation.snapshot_sha256,
            self.state.input_ref.sha256,
            self.state.context_version,
            self.operation.identity.simulation,
        ):
            raise AgentError("threat_model_scope_invalid")
        return model

    def validate_completion(self):
        try:
            self.published_model()
        except AgentError as exc:
            raise ArtifactContractError(
                str(self.operation.operation_id),
                2,
                [
                    ValidationIssue(
                        path="stages/phase-2/threat-scenarios.md", code=exc.code
                    ).model_dump(mode="json")
                ],
            ) from None

    def save(self):
        self.work.threat_state = self.state.model_dump(mode="json")
