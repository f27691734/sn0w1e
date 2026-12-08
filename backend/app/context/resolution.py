from collections import defaultdict
from pathlib import PurePosixPath
import re

from .entities import ContextIndex, Relation, Symbol
from .security import annotate

TYPE_KINDS = {"class", "struct", "interface", "enum"}
RESOLVED = {"resolved", "declared_type"}


class Resolver:
    def __init__(self, index: ContextIndex):
        self.index = index
        self.symbols = {item.id: item for item in index.symbols}
        self.by_qualified = defaultdict(list)
        self.by_suffix = defaultdict(list)
        self.by_scope = defaultdict(list)
        self.go_packages = defaultdict(list)
        self.c_globals = defaultdict(list)
        for symbol in index.symbols:
            if symbol.kind == "module":
                self.by_qualified[(symbol.language, symbol.module)].append(symbol)
            else:
                self.by_qualified[(symbol.language, symbol.qualified_name)].append(symbol)
                self.by_scope[(symbol.parent_id, symbol.name)].append(symbol)
                parts = symbol.qualified_name.split(".")
                for length in range(1, min(16, len(parts)) + 1):
                    self.by_suffix[(symbol.language, ".".join(parts[-length:]))].append(symbol)
                if symbol.language == "Go":
                    self.go_packages[(PurePosixPath(symbol.file_path).parent, symbol.name)].append(symbol)
                if symbol.language in {"C", "C++"} and not symbol.is_static and "." not in symbol.qualified_name:
                    self.c_globals[symbol.name].append(symbol)
        self.argument_names: dict[str, list[str]] = {}
        self.receiver_offsets: dict[str, int] = {}
        for statements in index.statements.values():
            self.collect_arguments(statements)

    def collect_arguments(self, statements):
        stack = list(statements)
        while stack:
            item = stack.pop()
            if item.expression:
                expressions = [item.expression]
                while expressions:
                    expression = expressions.pop()
                    if expression.kind == "call" and expression.relation_id:
                        self.argument_names[expression.relation_id] = [
                            f"{child.argument_name}={child.name}" if child.argument_name else child.name
                            for child in expression.children
                        ]
                    expressions.extend(expression.children)
                    if expression.receiver:
                        expressions.append(expression.receiver)
            for branch in item.branches:
                stack.extend(branch)

    def resolve_all(self):
        for relation in self.index.relations:
            if relation.resolution == "entry_parameter":
                continue
            if relation.kind == "assignment":
                relation.resolution = "local"
                continue
            self.resolve(relation)
            eligible_marker = relation.kind == "call" or (
                relation.kind == "reference" and relation.target_name.endswith((".args", ".form", ".GET", ".POST"))
            )
            if eligible_marker and relation.target_id is None and relation.resolution not in {"shadowed", "ambiguous", "dynamic", "local"}:
                annotate(relation, self.index.units[relation.file_path].language)

    def qualified(self, name: str, language: str):
        values = []
        languages = ("C", "C++") if language in {"C", "C++"} else (language,)
        for candidate_language in languages:
            matches = self.by_qualified.get((candidate_language, name))
            if matches is None:
                matches = self.by_suffix.get((candidate_language, name), []) if language == "Python" else []
            values.extend(matches[:102])
        return values

    def choose(self, relation: Relation, candidates: list[Symbol], declared_type=False, bound_receiver=False):
        candidates = [item for item in candidates if not (
            item.is_static and item.language in {"C", "C++"} and item.file_path != relation.file_path
        )]
        if len(candidates) > 100:
            relation.resolution = "ambiguous"
            relation.candidates = [item.id for item in candidates[:20]]
            if "重名候选超过 100，部分关系保持未解析状态。" not in self.index.warnings:
                self.index.warnings.append("重名候选超过 100，部分关系保持未解析状态。")
            return
        if relation.kind == "call":
            definitions = [item for item in candidates if item.is_definition]
            candidates = definitions or candidates
            args = self.argument_names.get(relation.id)
            if args is not None and len(candidates) > 1:
                matching = [item for item in candidates if len(item.parameters) - int(item.has_bound_receiver and (bound_receiver or item.is_classmethod)) == len(args)]
                candidates = matching or candidates
        unique = {item.id: item for item in candidates}
        relation.candidates = list(unique)[:20]
        if len(unique) == 1:
            target = next(iter(unique.values()))
            if target.is_static and target.language in {"C", "C++"} and target.file_path != relation.file_path:
                relation.resolution = "external"
                return
            relation.target_id = target.id
            self.receiver_offsets[relation.id] = int(
                target.has_bound_receiver and (bound_receiver or target.is_classmethod)
            )
            relation.resolution = "declared_type" if declared_type else "resolved"
        elif unique:
            relation.resolution = "ambiguous"
        else:
            relation.resolution = "external"

    def resolve(self, relation):
        owner = self.symbols[relation.source_id]
        unit = self.index.units[relation.file_path]
        raw = relation.target_name
        name = re.sub(r"\([^()]*\)", "", raw).replace("::", ".").replace("->", ".")
        if not re.fullmatch(r"[\w.~]+", name):
            relation.resolution = "dynamic"
            return
        first, _, remainder = name.partition(".")
        chain = []
        symbol = owner
        while symbol:
            chain.append(symbol)
            symbol = self.symbols.get(symbol.parent_id)
        imports = dict(unit.imports)
        for scope in reversed(chain):
            if unit.language == "Python" and scope.kind in TYPE_KINDS and owner.kind in {"function", "method"}:
                continue
            imports.update(unit.scope_imports.get(scope.id, {}))
        if not remainder:
            for scope in chain:
                if unit.language == "Python" and scope.kind in TYPE_KINDS and owner.kind in {"function", "method"}:
                    continue
                if name in unit.local_names.get(scope.id, set()):
                    relation.resolution = "local" if relation.kind == "reference" else "shadowed"
                    return
                if unit.language == "C++" and scope.kind == "module":
                    prefix = unit.relation_namespaces.get(relation.id, "")
                    if prefix:
                        namespaced = self.qualified(prefix + "." + name, unit.language)
                        if namespaced:
                            self.choose(relation, namespaced)
                            return
                lexical = self.by_scope.get((scope.id, name), [])
                if unit.language == "C++" and scope.kind == "module":
                    namespace = unit.relation_namespaces.get(relation.id, "")
                    expected_name = ".".join(filter(None, (namespace, name)))
                    lexical = [candidate for candidate in lexical if candidate.qualified_name == expected_name]
                if lexical:
                    self.choose(relation, lexical)
                    return
        local_bound = any(first in unit.local_names.get(scope.id, set()) for scope in chain)
        if remainder and first in imports and local_bound and not any(
            first in unit.local_types.get(scope.id, {}) for scope in chain
        ):
            relation.resolution = "shadowed"
            return
        if first in imports and not local_bound:
            imported = imports[first]
            if unit.language == "Go":
                self.resolve_go_import(relation, imported, remainder)
                return
            full = ".".join(filter(None, (imported, remainder)))
            relation.target_name = full[:512]
            self.choose(relation, self.qualified(full, unit.language))
            return
        if remainder:
            declared = None
            if first in {"self", "cls", "this"}:
                class_symbol = next((item for item in chain if item.kind in TYPE_KINDS), None)
                declared = class_symbol.qualified_name if class_symbol else None
            for scope in chain:
                if declared:
                    break
                declared = unit.local_types.get(scope.id, {}).get(first)
            if declared:
                declared = re.sub(r"<.*>|\[.*\]", "", declared).strip("*& ")
                type_first, _, rest = declared.partition(".")
                if type_first in imports:
                    declared = ".".join(filter(None, (imports[type_first], rest)))
                elif "." not in declared and unit.module:
                    declared = unit.module + "." + declared
                full = declared + "." + remainder
                relation.target_name = full[:512]
                self.choose(relation, self.qualified(full, unit.language), declared_type=first not in {"self", "cls", "this"}, bound_receiver=True)
                return
            # Qualified class/namespace/module names require matching their prefix.
            for scope in chain:
                prefix = scope.qualified_name.rpartition(".")[0] if scope.kind != "module" else unit.module
                candidates = self.qualified(".".join(filter(None, (prefix, name))), unit.language)
                if candidates:
                    self.choose(relation, candidates)
                    return
            self.choose(relation, self.qualified(name, unit.language))
            return
        if unit.language == "Go":
            candidates = self.go_packages.get((PurePosixPath(unit.path).parent, name), [])[:102]
        elif unit.language in {"C", "C++"}:
            candidates = self.c_globals.get(name, [])[:102]
        elif unit.language == "Java":
            # Java methods require class qualification or a lexical class scope.
            candidates = []
        else:
            candidates = []
        self.choose(relation, candidates)

    def resolve_go_import(self, relation, module_path, member):
        candidates = []
        for root, module in self.index.go_modules.items():
            if module_path != module and not module_path.startswith(module + "/"):
                continue
            suffix = module_path[len(module):].strip("/")
            directory = PurePosixPath(root) / suffix
            candidates.extend(self.go_packages.get((directory, member), [])[:102])
        relation.target_name = module_path + "." + member
        self.choose(relation, candidates)
