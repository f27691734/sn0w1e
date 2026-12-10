import json
import os
from pathlib import Path
import subprocess
from uuid import UUID

import pytest
from sqlalchemy import select

from app.agent_v2.errors import V2Error
from app.agent_v2.gateways.git_metadata import GitMetadataGateway
from app.agent_v2.gateways.metadata import MetadataGateway
from app.agent_v2.models import GitCommitRecord, GitHistory, ProfileVersion
from app.agent_v2.recon.contracts import ProjectProfile, ReconInput
from app.agent_v2.recon.service import create_recon_run, run_recon_batch, summary
from app.agent_v2.service import read_state


@pytest.fixture
def git_source(repository, tmp_path, monkeypatch, request):
    _, _, snapshot, *_ = repository
    root = tmp_path / "history.git"
    environment = {**os.environ, "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
    def git(*args, data=None):
        return subprocess.run(["git", f"--git-dir={root}", *args], input=data, capture_output=True,
            check=True, env=environment, timeout=10).stdout.strip().decode()
    object_format = getattr(request, "param", "sha1")
    subprocess.run(["git", "init", "--bare", f"--object-format={object_format}", str(root)], check=True, capture_output=True)
    blob = git("hash-object", "-w", "--stdin", data=b"def auth(): return 'GIT_BODY_SENTINEL'\n")
    tree = git("mktree", data=f"100644 blob {blob}\tauth.py\n".encode())
    commits = []
    for i in range(5):
        commits.append(git("commit-tree", tree, *(["-p", commits[-1]] if commits else []), "-m", f"security metadata {i}"))
    branch = git("commit-tree", tree, "-p", commits[0], "-m", "other branch")
    dangling = git("commit-tree", tree, "-m", "dangling available history")
    git("update-ref", "refs/heads/main", commits[-1])
    git("update-ref", "refs/heads/other", branch)
    # An invalid include would break ordinary Git config parsing. R1 ignores it.
    with (root / "config").open("a") as config:
        config.write('\n[include]\npath = /nonexistent/forbidden-git-config\n')
    registry = tmp_path / "registry.json"
    registry.write_text(json.dumps({"sources": {"fixture": {"path": str(root),
        "snapshot_sha256": snapshot.sha256, "object_format": object_format}}}))
    monkeypatch.setenv("AUDIT_V2_GIT_REGISTRY", str(registry))
    return root, commits + [branch, dangling], registry


def test_git_includes_all_available_objects_branches_and_dangling_commits(repository, git_source):
    _, _, snapshot, *_ = repository
    root, identifiers, _ = git_source
    gateway = GitMetadataGateway("fixture", snapshot.sha256)
    inventory = gateway.freeze()
    assert set(inventory.commit_ids) == set(identifiers)
    results = [gateway.inspect(oid) for oid in inventory.commit_ids]
    assert all("GIT_BODY_SENTINEL" not in result.model_dump_json() for result in results)
    assert any(change.path == "auth.py" for result in results for change in result.changes)
    assert any("sensitive_path_change" in result.signals for result in results)


def test_git_batches_process_every_frozen_commit_without_recent_n_sampling(repository, git_source):
    factory, storage, snapshot, *_ = repository
    _, identifiers, _ = git_source
    with factory.begin() as session:
        row = create_recon_run(session, MetadataGateway(session, storage), ReconInput(snapshot_id=UUID(snapshot.id), git_source_id="fixture"))
        identifier = row.id
    states = []
    for _ in range(5):
        with factory.begin() as session:
            row = run_recon_batch(session, UUID(identifier), MetadataGateway(session, storage), GitMetadataGateway, batch_size=2)
            states.append(read_state(row).status)
            if row.status == "completed":
                history = session.scalar(select(GitHistory))
                result = summary(session, history)
                assert result.planned == result.processed == len(identifiers) and result.failed == 0
                assert result.inventory_complete
                records = session.scalars(select(GitCommitRecord)).all()
                assert {record.oid for record in records} == set(identifiers)
                assert all(record.status == "completed" for record in records)
                profile = ProjectProfile.model_validate(session.scalar(select(ProfileVersion)).profile)
                assert profile.git.status == "completed" and "archive_git_tree_equivalence_not_verified" in profile.unknowns
                break
    assert states == ["paused", "paused", "paused", "completed"]


def test_shallow_history_cannot_be_reported_complete(repository, git_source):
    factory, storage, snapshot, *_ = repository
    root, identifiers, _ = git_source
    (root / "shallow").write_text(identifiers[4] + "\n")
    with factory.begin() as session:
        row = create_recon_run(session, MetadataGateway(session, storage), ReconInput(snapshot_id=UUID(snapshot.id), git_source_id="fixture"))
        run_recon_batch(session, UUID(row.id), MetadataGateway(session, storage), GitMetadataGateway)
        assert row.status == "incomplete"
        profile = ProjectProfile.model_validate(session.scalar(select(ProfileVersion)).profile)
        assert profile.git.shallow and "shallow_history" in profile.git.limitations


def test_one_commit_failure_does_not_skip_other_commits(repository, git_source, monkeypatch):
    factory, storage, snapshot, *_ = repository
    _, identifiers, _ = git_source
    original = GitMetadataGateway.inspect
    def inspect_commit(self, oid):
        if oid == identifiers[0]:
            raise V2Error("git_metadata_command_failed")
        return original(self, oid)
    monkeypatch.setattr(GitMetadataGateway, "inspect", inspect_commit)
    with factory.begin() as session:
        row = create_recon_run(session, MetadataGateway(session, storage), ReconInput(snapshot_id=UUID(snapshot.id), git_source_id="fixture"))
        run_recon_batch(session, UUID(row.id), MetadataGateway(session, storage), GitMetadataGateway)
        assert row.status == "incomplete"
        history = session.scalar(select(GitHistory))
        report = summary(session, history)
        assert report.processed == len(identifiers) and report.failed == 1


def test_git_source_must_be_admin_registered_and_bound_to_snapshot(repository, git_source):
    factory, storage, snapshot, *_ = repository
    _, _, registry = git_source
    data = json.loads(registry.read_text())
    data["sources"]["fixture"]["snapshot_sha256"] = "f" * 64
    registry.write_text(json.dumps(data))
    with factory.begin() as session:
        row = create_recon_run(session, MetadataGateway(session, storage), ReconInput(snapshot_id=UUID(snapshot.id), git_source_id="fixture"))
        run_recon_batch(session, UUID(row.id), MetadataGateway(session, storage), GitMetadataGateway)
        assert row.status == "incomplete"
        profile = ProjectProfile.model_validate(session.scalar(select(ProfileVersion)).profile)
        assert "git_source_not_authorized" in profile.git.limitations


def test_git_rejects_external_alternates_and_cannot_inject_commands(repository, git_source):
    _, _, snapshot, *_ = repository
    root, *_ = git_source
    (root / "objects/info/alternates").write_text("/etc\n")
    gateway = GitMetadataGateway("fixture", snapshot.sha256)
    with pytest.raises(V2Error, match="git_metadata_unavailable"):
        gateway.freeze()
    with pytest.raises(V2Error, match="git_invalid_object_id"):
        gateway.inspect("HEAD; touch /tmp/forbidden")


@pytest.mark.parametrize("git_source", ["sha256"], indirect=True)
def test_sha256_git_object_format(repository, git_source):
    _, _, snapshot, *_ = repository
    gateway = GitMetadataGateway("fixture", snapshot.sha256)
    frozen = gateway.freeze()
    assert frozen.object_format == "sha256" and all(len(oid) == 64 for oid in frozen.commit_ids)
    assert gateway.inspect(frozen.commit_ids[0]).oid == frozen.commit_ids[0]


def test_missing_git_binary_is_explicit_and_does_not_invent_empty_history(repository, git_source, monkeypatch):
    factory, storage, snapshot, *_ = repository
    monkeypatch.setattr("app.agent_v2.gateways.git_metadata.shutil.which", lambda *_: None)
    with factory.begin() as session:
        row = create_recon_run(session, MetadataGateway(session, storage), ReconInput(snapshot_id=UUID(snapshot.id), git_source_id="fixture"))
        run_recon_batch(session, UUID(row.id), MetadataGateway(session, storage), GitMetadataGateway)
        profile = ProjectProfile.model_validate(session.scalar(select(ProfileVersion)).profile)
        assert row.status == "incomplete" and not profile.git.inventory_complete
        assert "git_binary_unavailable" in profile.git.limitations
