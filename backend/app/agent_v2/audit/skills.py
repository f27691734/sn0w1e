"""Versioned, local Security Skills/Plays; repository data cannot edit policy."""
from typing import Literal

from pydantic import Field

from ..contracts import Contract


class SecurityPlay(Contract):
    id: str
    version: Literal["1.0"] = "1.0"
    questions: tuple[str, ...] = Field(min_length=1, max_length=12)
    evidence_requirements: tuple[str, ...] = Field(min_length=1, max_length=8)


REQUIREMENTS = ("Program-verified code anchors for every asserted operation/control.",
    "Explicit attacker identity, influence, reachability and deployment assumptions.",
    "Inspect parameter transformations and controls on each selected path; indexed paths alone do not prove data flow.")
PLAYS = {
    "attack_surface": ("Who can reach this entry, under which identity and trust boundary?",
        "Which user-controlled parameters reach downstream sensitive operations? Inspect alternate entry points, not just the first path.",
        "Are validation and authorization effective for these exact values and operations?"),
    "sink": ("Where do the sensitive arguments originate? Enumerate callers in different files/modules and alternate paths.",
        "Which preconditions make the operation dangerous, and which controls apply before it?",
        "Distinguish argument passing from shell evaluation, bound SQL from query construction, and safe types from untrusted objects."),
    "business_logic": ("Identify the actor, tenant/owner, protected asset and operation; compare the identity used for lookup with the identity authorized.",
        "Can operation ordering, state transitions, retries or shared state violate an invariant?",
        "Inspect at least one alternate entry/path or an explicit unresolved alternative before making a no-issue recommendation."),
    "rule": ("Re-read the specific coding-rule concern and its context; a match is not a vulnerability proof.",
        "Check keys, logging data sensitivity, crypto purpose, input controls, exception behavior and security configuration in the affected scope."),
    "historical": ("Historical metadata is a prioritization hint. Inspect current code and current controls without treating commit wording as truth.",
        "Could alternate callers or shared components retain the same root cause? Do not read Git patches during Recon."),
}
CATEGORIES = {
    "sql": ("Inspect SQL text versus parameter values and actual binding APIs; escaping is context-specific.",),
    "command": ("Inspect shell invocation, executable selection, arguments and attacker influence separately; Runtime.exec/argv alone do not establish shell injection.",),
    "xss": ("Determine HTML/attribute/URL/JavaScript output context and context-correct encoding; identify any trusted-template assumptions.",),
    "ssrf": ("Trace URL/host/redirect influence, address resolution and allowlist semantics. Network reachability remains an explicit assumption.",),
    "path": ("Check canonicalization, base-directory containment, absolute paths and symlink assumptions across all file operations.",),
    "deserialization": ("Identify object format/type restrictions, integrity/authenticity and reachable callbacks; do not generate a payload or PoC.",),
    "memory": ("Compare actual buffer capacity and byte counts, terminators, integer conversions, lifetimes and error paths.",),
    "authorization": ("Check object ownership and tenant scope at the protected operation, including alternate routes and privileged helper reuse.",),
}


def select_plays(driver, category):
    selected = [SecurityPlay(id="v2/" + driver, questions=PLAYS[driver], evidence_requirements=REQUIREMENTS)]
    for name, questions in CATEGORIES.items():
        if name in category.lower():
            selected.append(SecurityPlay(id="v2/category/" + name, questions=questions, evidence_requirements=REQUIREMENTS))
    return [play.model_dump(mode="json") for play in selected]
