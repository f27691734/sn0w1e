"""Load only server-owned resources explicitly allowed for this phase."""
import hashlib
import json
from pathlib import Path, PurePosixPath

from pydantic import Field

from ..schemas.common import Contract, Phase
from .errors import AgentError


class PhaseResources(Contract):
    stage: str
    resources: tuple[str, ...]


class SkillManifest(Contract):
    version: str = Field(pattern=r"^1\.0$")
    phases: dict[str, PhaseResources]


class SkillLoader:
    def __init__(self, package_root=None):
        self.package_root = Path(package_root or Path(__file__).resolve().parents[1])
        self.root = self.package_root / "skills" / "repo-security-audit"

    def read_owned(self, base, name):
        relative = PurePosixPath(name)
        if (relative.is_absolute() or "\\" in name or any(part in {"", ".", ".."} for part in name.split("/"))
                or any(ord(char) < 32 for char in name)):
            raise AgentError("skill_path_denied")
        path = base.joinpath(*relative.parts)
        for parent in (path, *path.parents):
            if parent.is_symlink():
                raise AgentError("skill_symlink_denied")
            if parent == base:
                break
        try:
            if path.stat().st_size > 64000:
                raise AgentError("skill_resource_too_large")
            return path.read_text(encoding="utf-8")
        except OSError:
            raise AgentError("skill_resource_unavailable") from None

    def catalog(self, phase):
        phase = Phase(phase)
        try:
            manifest = SkillManifest.model_validate_json(self.read_owned(self.root, "skill-manifest.json"))
            item = manifest.phases[str(int(phase))]
            expected = f"stages/phase-{int(phase)}-"
            if not item.stage.startswith(expected):
                raise ValueError()
            if any(not name.startswith(("capabilities/", "references/", "templates/", "roles/", "contracts/")) for name in item.resources):
                raise ValueError()
            if any(name.startswith("contracts/") and name != f"contracts/phase-{int(phase)}-contract.yaml" for name in item.resources):
                raise ValueError()
            if phase != Phase.vulnerability_identification and any(name.startswith("roles/") for name in item.resources):
                raise ValueError()
            return item
        except (ValueError, KeyError):
            raise AgentError("skill_manifest_invalid") from None

    def fingerprint(self, phase):
        catalog = self.catalog(phase)
        texts = {"agent": self.read_owned(self.package_root, "agents/security-auditor.md"),
            "skill": self.read_owned(self.root, "SKILL.md"), catalog.stage: self.read_owned(self.root, catalog.stage)}
        for name in catalog.resources:
            texts[name] = self.read_owned(self.root, name)
        return hashlib.sha256(json.dumps(texts, ensure_ascii=False, sort_keys=True).encode()).hexdigest()

    def initial(self, phase):
        item = self.catalog(phase)
        return "\n\n".join((self.read_owned(self.package_root, "agents/security-auditor.md"),
            self.read_owned(self.root, "SKILL.md"), self.read_owned(self.root, item.stage)))

    def resource(self, phase, name):
        if name not in self.catalog(phase).resources:
            raise AgentError("skill_resource_not_authorized")
        return self.read_owned(self.root, name)
