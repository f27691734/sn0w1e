import importlib

from tree_sitter import Language, Parser

MODULES = {
    "Python": "tree_sitter_python", "Java": "tree_sitter_java", "C": "tree_sitter_c",
    "C++": "tree_sitter_cpp", "Go": "tree_sitter_go",
}
MAX_AST_NODES = 100_000


class AstParser:
    def __init__(self):
        self.parsers: dict[str, Parser] = {}

    def parse(self, language: str, content: bytes, consumer=None) -> dict:
        if language not in self.parsers:
            module = importlib.import_module(MODULES[language])
            self.parsers[language] = Parser(Language(module.language()))
        parser = self.parsers[language]
        parser.reset()
        parser.timeout_micros = 2_000_000
        try:
            tree = parser.parse(content)
        except ValueError:
            return {"parse_status": "timeout", "reason": "AST 解析超过 2 秒限制。"}

        if consumer is not None:
            consumer(tree)
        cursor = tree.walk()
        count = errors = 0
        limited = False
        while True:
            node = cursor.node
            if node.is_named or node.is_missing:
                count += 1
                errors += int(node.is_error or node.is_missing)
            if count >= MAX_AST_NODES:
                limited = True
                break
            if cursor.goto_first_child():
                continue
            while not cursor.goto_next_sibling():
                if not cursor.goto_parent():
                    return self.summary(tree, count, errors, limited)
        return self.summary(tree, count, errors, limited)

    @staticmethod
    def summary(tree, count: int, errors: int, limited: bool) -> dict:
        return {
            "parse_status": "syntax_error" if tree.root_node.has_error else "parsed",
            "root_type": tree.root_node.type,
            "named_node_count": count,
            "parse_error_count": errors,
            "reason": "AST 节点计数达到 100000 上限。" if limited else None,
        }
