import re
from pathlib import PurePosixPath

from .entities import ContextIndex, Expression, FileUnit, Relation, Statement, Symbol, new_key
from .syntax import (
    ASSIGNMENT_NODES, BRANCH_NODES, CALL_NODES, CLASS_NODES, FUNCTION_NODES, IDENTIFIER_NODES,
    argument_nodes, call_name, call_receiver, declarator_name, function_declarator, parameters, text, walk,
)

MAX_SYMBOLS = 20_000
MAX_RELATIONS = 50_000
MAX_IR_DEPTH = 64


class FileExtractor:
    def __init__(self, index: ContextIndex, file_path: str, language: str, content: bytes, tree):
        self.index = index
        self.file_path, self.language, self.content, self.root = file_path, language, content, tree.root_node
        self.nodes = list(walk(self.root, on_limit=lambda: self.warn("上下文 AST 遍历达到 100000 节点上限。")))
        self.ir_nodes = 0
        self.by_key = {self.key(node): node for node in self.nodes}
        self.node_symbols: dict[tuple, Symbol] = {}
        self.relations: dict[tuple, Relation] = {}
        self.declaration_spans: set[tuple[int, int]] = set()
        module = str(PurePosixPath(file_path).with_suffix("")).replace("/", ".")
        if language == "Java":
            package = next((node for node in self.nodes if node.type == "package_declaration"), None)
            module = text(content, package).removeprefix("package").strip(" ;\n") if package else ""
        elif language == "Go":
            module = str(PurePosixPath(file_path).parent).replace("/", ".").strip(".")
        elif language in {"C", "C++"}:
            module = ""
        elif module.endswith(".__init__"):
            module = module.removesuffix(".__init__")
        if len(module) > 512:
            module = str(PurePosixPath(file_path).with_suffix("")).replace("/", ".")
            self.warn("模块名称超过 512 字符，按文件路径建立索引。")
        self.unit = FileUnit(file_path, language, module)
        self.index.units[file_path] = self.unit
        self.module_symbol = Symbol(
            new_key(), file_path, language, module, PurePosixPath(file_path).name,
            file_path, "module", None, 0, len(content), 1,
            max(1, len(content.split(b"\n"))), PurePosixPath(file_path).name,
        )
        self.module_symbol.end_column = len(content.rsplit(b"\n", 1)[-1]) + 1
        self.node_symbols[self.key(self.root)] = self.module_symbol

    @staticmethod
    def key(node):
        return node.type, node.start_byte, node.end_byte

    def owner(self, node, include_self=False):
        parent = node if include_self else node.parent
        for _ in range(128):
            if parent is None:
                break
            symbol = self.node_symbols.get(self.key(parent))
            if symbol is not None:
                return symbol
            if parent.type in FUNCTION_NODES or parent.type in CLASS_NODES:
                self.warn("部分作用域未索引，相关关系未推导。")
                return None
            parent = parent.parent
        if parent is not None:
            self.warn("作用域深度超过 128，相关关系未推导。")
            return None
        return self.module_symbol

    def run(self):
        self.index.symbols.append(self.module_symbol)
        for node in self.nodes:
            if len(self.index.symbols) >= MAX_SYMBOLS:
                self.warn("符号索引达到 20000 上限。")
                break
            if node.type in CLASS_NODES or node.type in FUNCTION_NODES:
                self.add_symbol(node)
        self.read_imports()
        for symbol in self.node_symbols.values():
            self.unit.local_names[symbol.id] = set(symbol.parameters) | set(symbol.parameter_types)
            self.unit.local_types[symbol.id] = dict(symbol.parameter_types)
        for node in self.nodes:
            if len(self.index.relations) >= MAX_RELATIONS:
                self.warn("关系索引达到 50000 上限。")
                break
            if node.type in CALL_NODES:
                self.add_relation(node, call_name(node, self.content), "call")
            elif node.type in ASSIGNMENT_NODES:
                left = self.assignment_left(node)
                for name in self.names(left):
                    owner = self.owner(node)
                    if owner is None:
                        continue
                    self.unit.local_names[owner.id].add(name)
                    declared = self.declared_type(node)
                    value = node.child_by_field_name("right") or node.child_by_field_name("value")
                    if not declared and value and value.type in CALL_NODES:
                        candidate = call_name(value, self.content)
                        if candidate.split(".")[-1][:1].isupper():
                            declared = candidate
                    if declared:
                        self.unit.local_types[owner.id][name] = declared
                self.add_relation(node, ", ".join(self.names(left))[:512], "assignment")
            elif node.type in IDENTIFIER_NODES and self.is_reference(node):
                self.add_relation(node, text(self.content, node), "reference")
            elif node.type == "subscript":
                name = text(self.content, node.child_by_field_name("value"))
                if name.endswith((".args", ".form", ".GET", ".POST")):
                    self.add_relation(node, name, "reference")
        self.add_route_parameters()
        for key, symbol in self.node_symbols.items():
            node = self.by_key.get(key)
            if node is None or symbol.kind not in {"function", "method", "module"}:
                continue
            body = node.child_by_field_name("body") or node
            self.index.statements[symbol.id] = self.statements(body, symbol.id, 0)

    def add_route_parameters(self):
        if self.language != "Python":
            return
        route_methods = {"get", "post", "put", "patch", "delete", "route", "websocket"}
        constructors = {"fastapi.FastAPI", "fastapi.APIRouter", "flask.Flask", "flask.Blueprint"}
        module_types = self.unit.local_types.get(self.module_symbol.id, {})
        for key, symbol in self.node_symbols.items():
            node = self.by_key.get(key)
            if node is None or symbol.kind not in {"function", "method"}:
                continue
            decorated = node.parent if node.parent and node.parent.type == "decorated_definition" else None
            if decorated is None:
                continue
            recognized = False
            for decorator in decorated.named_children:
                if decorator.type != "decorator":
                    continue
                value = text(self.content, decorator).removeprefix("@").partition("(")[0]
                receiver, _, method = value.rpartition(".")
                declared = module_types.get(receiver)
                constructor = self.unit.imports.get(declared, declared) if declared else None
                if method in route_methods and constructor in constructors:
                    recognized = True
            if not recognized:
                continue
            parameters_node = node.child_by_field_name("parameters")
            if parameters_node is None:
                continue
            for parameter in parameters_node.named_children:
                value = text(self.content, parameter)
                if "Depends(" in value or "Security(" in value:
                    continue
                name = parameter if parameter.type == "identifier" else parameter.child_by_field_name("name")
                if name is None:
                    name = next((child for child in parameter.named_children if child.type == "identifier"), None)
                label = text(self.content, name)
                if label not in symbol.parameters or label in {"self", "cls"}:
                    continue
                relation = self.add_relation(name, label, "reference")
                if relation:
                    relation.resolution = "entry_parameter"
                    relation.security_role, relation.security_category = "source", "input"
                    self.index.parameter_sources.setdefault(symbol.id, {})[label] = relation.id

    def warn(self, message):
        if message not in self.index.warnings:
            self.index.warnings.append(message)

    def read_imports(self):
        for node in self.nodes:
            if node.type not in {"import_from_statement", "import_statement", "import_declaration", "import_spec"}:
                continue
            value = text(self.content, node)
            scope = self.owner(node)
            if scope is None:
                continue
            imports = self.unit.imports if scope.kind == "module" else self.unit.scope_imports.setdefault(scope.id, {})
            if node.type == "import_from_statement":
                module = text(self.content, node.child_by_field_name("module_name")).strip()
                if module.startswith("."):
                    dots = len(module) - len(module.lstrip("."))
                    offset = dots - int(PurePosixPath(self.file_path).stem == "__init__")
                    parts = self.unit.module.split(".")
                    base = parts[:-offset] if offset else parts
                    module = ".".join(base + ([module[dots:]] if module[dots:] else []))
                for imported in node.children_by_field_name("name"):
                    original = text(self.content, imported.child_by_field_name("name")) if imported.type == "aliased_import" else text(self.content, imported)
                    alias = text(self.content, imported.child_by_field_name("alias")) or original
                    if original != "*":
                        imports[alias] = ".".join(filter(None, (module, original)))
                        self.add_relation(imported, imports[alias], "import")
            elif node.type == "import_statement":
                for imported in node.children_by_field_name("name"):
                    original = text(self.content, imported.child_by_field_name("name")) if imported.type == "aliased_import" else text(self.content, imported)
                    alias = text(self.content, imported.child_by_field_name("alias")) or original.split(".")[0]
                    imports[alias] = original if imported.type == "aliased_import" else alias
                    self.add_relation(imported, imports[alias], "import")
            elif node.type == "import_declaration" and self.language == "Java":
                match = re.fullmatch(r"import\s+(?:static\s+)?([\w.]+)\s*;", value.strip())
                if match:
                    imports[match[1].split(".")[-1]] = match[1]
                    self.add_relation(node, match[1], "import")
            elif node.type == "import_spec" and self.language == "Go":
                module = text(self.content, node.child_by_field_name("path")).strip('"`')
                alias = text(self.content, node.child_by_field_name("name")) or module.rsplit("/", 1)[-1]
                if alias not in {"_", "."}:
                    imports[alias] = module
                    self.add_relation(node, module, "import")

    def add_symbol(self, node):
        owner = self.owner(node)
        if owner is None:
            return
        name_node = node.child_by_field_name("name")
        declarator = None
        if name_node is None:
            declarator = function_declarator(node)
            name_node = declarator.child_by_field_name("declarator") if declarator else None
        name = declarator_name(name_node, self.content) or text(self.content, name_node)
        if not name:
            return
        kind = CLASS_NODES.get(node.type, "method" if owner.kind in set(CLASS_NODES.values()) else "function")
        prefix = owner.qualified_name if owner.kind != "module" else self.unit.module
        namespaces = []
        parent = node.parent
        while parent and self.language in {"C", "C++"}:
            if parent.type == "namespace_definition":
                namespaces.append(text(self.content, parent.child_by_field_name("name")).replace("::", "."))
            parent = parent.parent
        if owner.kind == "module" and namespaces:
            prefix = ".".join(reversed(namespaces))
        receiver = node.child_by_field_name("receiver")
        names, types = parameters(node, self.content)
        if receiver:
            _, receiver_types = parameters_for_receiver(receiver, self.content)
            if receiver_types:
                owner_type = next(iter(receiver_types.values()))
                prefix = ".".join(filter(None, (self.unit.module, owner_type)))
                kind = "method"
        declaration = node.parent if self.language == "Python" and node.parent and node.parent.type == "decorated_definition" else node
        body = node.child_by_field_name("body")
        header_end = body.start_byte if body else min(node.end_byte, node.start_byte + 1000)
        signature = self.content[declaration.start_byte:header_end].decode("utf-8", errors="replace").strip()[:1000]
        qualified = ".".join(filter(None, (prefix, name)))
        if len(name.split(".")[-1]) > 256 or len(qualified) > 2048:
            self.warn("符号名称或限定名称超长，部分符号未索引。")
            return
        symbol = Symbol(
            new_key(), self.file_path, self.language, self.unit.module, name.split(".")[-1],
            qualified, kind, owner.id,
            declaration.start_byte, declaration.end_byte, declaration.start_point.row + 1,
            declaration.end_point.row + 1, signature, names, types,
            is_definition=body is not None or node.type in CLASS_NODES, is_static=bool(re.search(r"\bstatic\b", signature)),
        )
        if receiver:
            symbol.parameter_types.update(receiver_types)
        symbol.column = declaration.start_point.column + 1
        symbol.end_column = declaration.end_point.column + 1
        if self.language == "Python" and node.parent and node.parent.type == "decorated_definition":
            decorators = [text(self.content, child) for child in node.parent.named_children if child.type == "decorator"]
            symbol.decorator_names = [value.strip().removeprefix("@").split("(")[0].rsplit(".", 1)[-1] for value in decorators]
            symbol.is_static = "staticmethod" in symbol.decorator_names
        self.index.symbols.append(symbol)
        self.node_symbols[self.key(node)] = symbol
        if name_node:
            self.declaration_spans.add((name_node.start_byte, name_node.end_byte))

    def add_relation(self, node, name, kind):
        if not name or len(self.index.relations) >= MAX_RELATIONS:
            return None
        existing = self.relations.get(self.key(node))
        if existing:
            return existing
        owner = self.owner(node)
        if owner is None:
            return None
        relation = Relation(
            new_key(), self.file_path, owner.id, name[:512], kind,
            node.start_point.row + 1, node.start_point.column + 1, node.end_point.row + 1,
            node.start_byte, node.end_byte,
        )
        self.relations[self.key(node)] = relation
        if self.language == "C++":
            namespaces = []
            parent = node.parent
            while parent:
                if parent.type == "namespace_definition":
                    namespaces.append(text(self.content, parent.child_by_field_name("name")).replace("::", "."))
                parent = parent.parent
            self.unit.relation_namespaces[relation.id] = ".".join(reversed(namespaces))
        self.index.relations.append(relation)
        return relation

    def is_reference(self, node):
        if (node.start_byte, node.end_byte) in self.declaration_spans:
            return False
        parent = node.parent
        for _ in range(8):
            if parent is None:
                break
            if parent.type.startswith("import") or parent.type == "package_declaration":
                return False
            if parent.type in {"formal_parameter", "parameter_declaration", "typed_parameter", "default_parameter"}:
                declared = parent.child_by_field_name("name") or parent.child_by_field_name("declarator")
                if declared and declared.start_byte <= node.start_byte < declared.end_byte:
                    return False
            if parent.type == "parameters" and node.parent == parent:
                return False
            if parent.type in CALL_NODES:
                function = parent.child_by_field_name("function") or parent.child_by_field_name("name")
                if function and function.start_byte <= node.start_byte < function.end_byte:
                    return False
            if parent.type in ASSIGNMENT_NODES:
                left = self.assignment_left(parent)
                if left and left.start_byte <= node.start_byte < left.end_byte:
                    return False
            parent = parent.parent
        return True

    def assignment_left(self, node):
        return node.child_by_field_name("left") or node.child_by_field_name("name") or node.child_by_field_name("declarator")

    def names(self, node):
        if node is None:
            return []
        if node.type in {"identifier", "attribute", "field_expression", "selector_expression"}:
            return [text(self.content, node).replace("->", ".")]
        if node.type in {"pointer_declarator", "array_declarator", "reference_declarator"}:
            name = declarator_name(node, self.content)
            return [name] if name else []
        if node.type in {"expression_list", "pattern_list", "tuple_pattern", "tuple"}:
            return [name for child in node.named_children for name in self.names(child)]
        return []

    def declared_type(self, node):
        declared = node.child_by_field_name("type")
        if declared is None and node.parent and node.parent.type in {"declaration", "local_variable_declaration"}:
            declared = node.parent.child_by_field_name("type")
        value = text(self.content, declared).strip("*& ")
        return "" if value in {"auto", "var"} else value

    def expression(self, node, scope, depth):
        self.ir_nodes += 1
        if self.ir_nodes > 100_000:
            self.warn("数据依赖中间表示达到 100000 节点上限。")
            return Expression("unknown")
        if node is None:
            return Expression("literal")
        if depth > MAX_IR_DEPTH:
            self.warn("表达式深度超过 64，部分数据依赖未索引。")
            return Expression("unknown")
        if node.type == "keyword_argument":
            value = self.expression(node.child_by_field_name("value"), scope, depth + 1)
            value.argument_name = text(self.content, node.child_by_field_name("name"))
            return value
        relation = self.relations.get(self.key(node))
        value = text(self.content, node)[:1000]
        if node.type in CALL_NODES:
            receiver = call_receiver(node)
            return Expression(
                "call", value, relation.id if relation else None,
                [self.expression(child, scope, depth + 1) for child in argument_nodes(node)],
                self.expression(receiver, scope, depth + 1) if receiver else None,
            )
        if node.type in {"identifier", "attribute", "selector_expression", "field_expression"}:
            return Expression("name", value.replace("->", "."), relation.id if relation else None)
        if node.type == "string" and any(child.type == "interpolation" for child in node.named_children):
            return Expression("combined", value, children=[
                self.expression(child, scope, depth + 1) for child in node.named_children
                if child.type == "interpolation"
            ])
        if node.type in {"string", "string_literal", "interpreted_string_literal", "raw_string_literal", "integer", "integer_literal", "number_literal", "true", "false", "none", "null_literal"}:
            return Expression("literal", value)
        if node.type == "subscript" and relation and relation.kind == "reference":
            return Expression("call", value, relation.id)
        return Expression("combined", value, relation.id if relation else None, [
            self.expression(child, scope, depth + 1) for child in node.named_children
            if child.type != "comment"
        ])

    def statements(self, node, scope, depth):
        self.ir_nodes += 1
        if self.ir_nodes > 100_000:
            self.warn("数据依赖中间表示达到 100000 节点上限。")
            return []
        if depth > MAX_IR_DEPTH:
            self.warn("语句深度超过 64，部分数据依赖未索引。")
            return []
        declared = self.node_symbols.get(self.key(node))
        if declared and declared.id != scope:
            return []
        if declared is None and (node.type in FUNCTION_NODES or node.type in CLASS_NODES):
            return []
        if node.type in ASSIGNMENT_NODES:
            right = node.child_by_field_name("right") or node.child_by_field_name("value")
            relation = self.relations.get(self.key(node))
            targets = self.names(self.assignment_left(node))
            operator = text(self.content, node.child_by_field_name("operator"))
            kind = "augment" if node.type == "augmented_assignment" or operator not in {"", "=", ":="} else "assign"
            if right and right.type in {"expression_list", "tuple", "list"} and len(targets) == len(right.named_children):
                return [Statement(kind, self.expression(value, scope, 0), [name], relation.id if relation else None)
                        for name, value in zip(targets, right.named_children)]
            return [Statement(kind, self.expression(right, scope, 0), targets, relation.id if relation else None)]
        if node.type == "return_statement":
            return [Statement("return", Expression("combined", children=[
                self.expression(child, scope, 0) for child in node.named_children
            ]))]
        if node.type == "if_statement":
            condition = node.child_by_field_name("condition")
            consequence = node.child_by_field_name("consequence")
            alternative = node.child_by_field_name("alternative")
            branches = [self.statements(child, scope, depth + 1) for child in (consequence, alternative) if child]
            return [
                Statement("expression", self.expression(condition, scope, 0)),
                Statement("branch", branches=branches, include_base=alternative is None),
            ]
        if node.type in {"while_statement", "for_statement", "for_in_statement"}:
            initializer = node.child_by_field_name("initializer")
            condition = node.child_by_field_name("condition")
            body = node.child_by_field_name("body")
            update = node.child_by_field_name("update")
            before = self.statements(initializer, scope, depth + 1) if initializer else []
            if condition:
                before.append(Statement("expression", self.expression(condition, scope, 0)))
            loop = self.statements(body, scope, depth + 1) if body else []
            if update:
                loop.extend(self.statements(update, scope, depth + 1))
            return before + [Statement("branch", branches=[loop])]
        if node.type in BRANCH_NODES:
            return [Statement("branch", branches=[
                self.statements(child, scope, depth + 1) for child in node.named_children
            ])]
        if node.type in CALL_NODES:
            return [Statement("expression", self.expression(node, scope, 0))]
        result = []
        for child in node.named_children:
            result.extend(self.statements(child, scope, depth + 1))
        return result


def parameters_for_receiver(receiver, content):
    names, types = [], {}
    for parameter in receiver.named_children:
        for name in parameter.children_by_field_name("name"):
            value = text(content, name)
            names.append(value)
            types[value] = text(content, parameter.child_by_field_name("type")).strip("*& ")
    return names, types
