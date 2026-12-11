"""Resource whitelist restricts each task to its selected professional role."""

from ..core.errors import AgentError
from .contracts import ROLES


class ScopedLoader:
    def __init__(self, base, role=None):
        if role is not None and role not in ROLES:
            raise AgentError("audit_role_not_authorized")
        self.base, self.role = base, role

    def catalog(self, phase):
        catalog = self.base.catalog(phase)
        return catalog.model_copy(
            update={
                "resources": tuple(
                    name
                    for name in catalog.resources
                    if not name.startswith("roles/")
                    or name == "roles/identification/" + str(self.role) + ".md"
                    or name == "roles/identification/README.md"
                )
            }
        )

    def initial(self, phase):
        return self.base.initial(phase)

    def fingerprint(self, phase):
        return self.base.fingerprint(phase)

    def resource(self, phase, name):
        if name not in self.catalog(phase).resources:
            raise AgentError("skill_resource_not_authorized")
        return self.base.resource(phase, name)
