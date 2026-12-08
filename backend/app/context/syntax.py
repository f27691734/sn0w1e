from tree_sitter import Node

CLASS_NODES = {
    "class_definition": "class", "class_declaration": "class", "class_specifier": "class",
    "struct_specifier": "struct", "type_spec": "struct", "interface_declaration": "interface", "enum_declaration": "enum",
}
FUNCTION_NODES = {"function_definition", "function_declaration", "method_declaration", "constructor_declaration"}
CALL_NODES = {"call", "call_expression", "method_invocation", "object_creation_expression", "new_expression"}
IDENTIFIER_NODES = {"identifier", "type_identifier", "field_identifier", "namespace_identifier"}
ASSIGNMENT_NODES = {
    "assignment", "augmented_assignment", "variable_declarator", "init_declarator",
    "short_var_declaration", "assignment_statement", "assignment_expression",
}
BRANCH_NODES = {"if_statement", "for_statement", "while_statement", "for_in_statement", "range_clause", "switch_statement", "try_statement"}
CALLABLE_KINDS = {"function", "method"}


def text(content: bytes, node: Node | None) -> str:
    return content[node.start_byte:node.end_byte].decode("utf-8", errors="replace") if node else ""


def walk(root: Node, limit=100_000, on_limit=None):
    cursor = root.walk()
    count = 0
    while count < limit:
        node = cursor.node
        count += 1
        if node.is_named:
            yield node
        if cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return
    if on_limit is not None:
        on_limit()


def declarator_name(node: Node | None, content: bytes) -> str:
    for _ in range(16):
        if node is None:
            return ""
        if node.type in IDENTIFIER_NODES or node.type in {"qualified_identifier", "destructor_name", "operator_name"}:
            return text(content, node).replace("::", ".")
        child = node.child_by_field_name("declarator") or node.child_by_field_name("name")
        if child is None:
            return ""
        node = child
    return ""


def function_declarator(node: Node) -> Node | None:
    candidate = node.child_by_field_name("declarator")
    for _ in range(16):
        if candidate is None or candidate.type == "function_declarator":
            return candidate
        candidate = candidate.child_by_field_name("declarator")
    return None


def parameters(node: Node, content: bytes) -> tuple[list[str], dict[str, str]]:
    parameter_node = node.child_by_field_name("parameters")
    if parameter_node is None:
        declarator = function_declarator(node)
        parameter_node = declarator.child_by_field_name("parameters") if declarator else None
    names, types = [], {}
    if parameter_node is None:
        return names, types
    for parameter in parameter_node.named_children:
        if parameter.type in {"comment", "positional_separator", "keyword_separator"}:
            continue
        candidates = parameter.children_by_field_name("name")
        if parameter.type == "identifier":
            candidates = [parameter]
        if not candidates:
            declaration = parameter.child_by_field_name("declarator")
            name = declarator_name(declaration, content)
            if not name and parameter.type in {"typed_parameter", "list_splat_pattern", "dictionary_splat_pattern"}:
                identifiers = [child for child in parameter.named_children if child.type == "identifier"]
                name = text(content, identifiers[0]) if identifiers else ""
            candidates = []
        else:
            name = ""
        values = [text(content, item) for item in candidates] or ([name] if name else [])
        for value in values:
            names.append(value)
            declared_type = text(content, parameter.child_by_field_name("type"))
            if declared_type:
                types[value] = declared_type.strip("*& ")
    return names, types


def call_name(node: Node, content: bytes) -> str:
    if node.type == "method_invocation":
        receiver = text(content, node.child_by_field_name("object"))
        name = text(content, node.child_by_field_name("name"))
        return f"{receiver}.{name}" if receiver else name
    if node.type in {"object_creation_expression", "new_expression"}:
        return text(content, node.child_by_field_name("type"))
    return text(content, node.child_by_field_name("function")).replace("::", ".").replace("->", ".")


def argument_nodes(node: Node) -> list[Node]:
    arguments = node.child_by_field_name("arguments")
    return [item for item in arguments.named_children if item.type != "comment"] if arguments else []


def call_receiver(node: Node) -> Node | None:
    if node.type == "method_invocation":
        return node.child_by_field_name("object")
    function = node.child_by_field_name("function")
    if function and function.type in {"attribute", "selector_expression", "field_expression"}:
        return function.child_by_field_name("object") or function.child_by_field_name("operand") or function.child_by_field_name("argument")
    return None
