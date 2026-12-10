"""Deterministic modeling hypotheses, not vulnerability or control judgments."""
from uuid import NAMESPACE_URL, uuid4, uuid5

from .contracts import EvidenceRef, ThreatEntity, ThreatModel


def build_model(state, profile, observations, total, limitations, cursor, failed):
    entities = {}
    metadata = EvidenceRef(kind="profile_metadata", evidence_id=profile.facts[0].evidence_id)
    def add(key, kind, assertion, label, evidence, **fields):
        identifier = uuid5(NAMESPACE_URL, f"v2:tm1:{profile.project_id}:{profile.snapshot_sha256}:{key}")
        if identifier not in entities:
            entities[identifier] = ThreatEntity(id=identifier, kind=kind, assertion=assertion,
                status="observed" if assertion.startswith("indexed_") or assertion == "repository_snapshot_present" else "assumption",
                label=label, evidence=tuple(evidence), **fields)
        return identifier
    add("repository", "asset", "repository_snapshot_present", "Indexed repository snapshot", [metadata])
    runtime = add("runtime", "principal", "potential_application_identity", "Potential application runtime identity", [metadata],
        preconditions=("runtime_identity_and_privileges_require_confirmation",))
    for bound in observations:
        item, ref = bound.observation, bound.evidence
        if item.role == "source":
            actor = add("actor:" + item.input_kind, "actor", "potential_input_controller",
                "Potential controller of " + item.input_kind, [ref], preconditions=("ability_to_control_input_requires_confirmation",))
            add("surface:" + str(item.id), "attack_surface", "indexed_input_api", item.api_name,
                [ref], observation_id=item.id, exposure="unknown")
            add("input-boundary:" + str(item.id), "trust_boundary", "hypothesized_input_boundary",
                "Potential input-to-application boundary", [ref], from_id=actor, to_id=runtime,
                observation_id=item.id,
                preconditions=("input_control_and_entry_reachability_require_confirmation",))
        elif item.role == "sink":
            add("operation:" + str(item.id), "sensitive_operation", "indexed_sensitive_api",
                item.api_name, [ref], observation_id=item.id)
            asset = add("resource:" + item.category, "asset", "potential_runtime_resource", "Potential " + item.category + " resource", [ref],
                preconditions=("api_semantics_and_deployed_resource_require_confirmation",))
            add("operation-boundary:" + str(item.id), "trust_boundary", "hypothesized_operation_boundary",
                "Potential application-to-resource boundary", [ref], from_id=runtime, to_id=asset,
                observation_id=item.id,
                preconditions=("runtime_authority_and_resource_boundary_require_confirmation",))
        else:
            add("control:" + str(item.id), "security_control", "indexed_control_pattern", item.api_name,
                [ref], observation_id=item.id, effectiveness="unknown")
    unknowns = {*profile.unknowns, "runtime_identity_and_privileges_unknown", "authentication_authorization_unverified",
        "entry_reachability_unverified", "deployment_trust_boundaries_unverified", "control_effectiveness_unverified",
        "index_annotations_are_approximate", "unindexed_or_dynamic_paths_not_analyzed"}
    return ThreatModel(version_id=uuid4(), parent_version_id=state.request.parent_version_id,
        run_id=state.run_id, project_id=profile.project_id, snapshot_id=profile.snapshot_id,
        snapshot_sha256=profile.snapshot_sha256, profile_version_id=profile.version_id,
        entities=tuple(entities.values()), observations=tuple(observations), unknowns=tuple(sorted(unknowns)),
        limitations=tuple(sorted(set(limitations))), indexed_observations=total, pending_cursor=cursor,
        unverified_observation_ids=tuple(failed))
