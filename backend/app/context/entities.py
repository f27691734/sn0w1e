from dataclasses import dataclass, field
from uuid import uuid4


def new_key():
    return str(uuid4())


@dataclass
class Symbol:
    id: str
    file_path: str
    language: str
    module: str
    name: str
    qualified_name: str
    kind: str
    parent_id: str | None
    start_byte: int
    end_byte: int
    line: int
    end_line: int
    signature: str
    parameters: list[str] = field(default_factory=list)
    parameter_types: dict[str, str] = field(default_factory=dict)
    is_definition: bool = True
    is_static: bool = False
    decorator_names: list[str] = field(default_factory=list)
    column: int = 1
    end_column: int = 1

    @property
    def has_bound_receiver(self):
        return (
            self.language == "Python" and self.kind == "method" and not self.is_static
            and bool(self.parameters)
        )

    @property
    def is_classmethod(self):
        return "classmethod" in self.decorator_names


@dataclass
class Relation:
    id: str
    file_path: str
    source_id: str
    target_name: str
    kind: str
    line: int
    column: int
    end_line: int
    start_byte: int
    end_byte: int
    target_id: str | None = None
    resolution: str = "unresolved"
    candidates: list[str] = field(default_factory=list)
    security_role: str | None = None
    security_category: str | None = None


@dataclass
class Expression:
    kind: str
    name: str = ""
    relation_id: str | None = None
    children: list["Expression"] = field(default_factory=list)
    receiver: "Expression | None" = None
    argument_name: str | None = None


@dataclass
class Statement:
    kind: str
    expression: Expression | None = None
    targets: list[str] = field(default_factory=list)
    relation_id: str | None = None
    branches: list[list["Statement"]] = field(default_factory=list)
    include_base: bool = True


@dataclass
class FileUnit:
    path: str
    language: str
    module: str
    imports: dict[str, str] = field(default_factory=dict)
    scope_imports: dict[str, dict[str, str]] = field(default_factory=dict)
    relation_namespaces: dict[str, str] = field(default_factory=dict)
    local_names: dict[str, set[str]] = field(default_factory=dict)
    local_types: dict[str, dict[str, str]] = field(default_factory=dict)


@dataclass
class Flow:
    id: str
    source_id: str
    sink_id: str
    symbol_id: str
    category: str
    path: list[str]
    fingerprint: str


@dataclass
class ContextIndex:
    symbols: list[Symbol] = field(default_factory=list)
    relations: list[Relation] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    units: dict[str, FileUnit] = field(default_factory=dict)
    statements: dict[str, list[Statement]] = field(default_factory=dict)
    go_modules: dict[str, str] = field(default_factory=dict)
    parameter_sources: dict[str, dict[str, str]] = field(default_factory=dict)
