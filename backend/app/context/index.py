from pathlib import PurePosixPath
import time

from .entities import ContextIndex
from .extraction import FileExtractor, MAX_RELATIONS, MAX_SYMBOLS
from .flow import FlowAnalyzer
from .resolution import Resolver


class ContextBuilder:
    def __init__(self):
        self.index = ContextIndex()
        self.syntax_errors = 0
        self.deadline = time.monotonic() + 40

    def add_file(self, file_path, language, content, tree):
        if time.monotonic() > self.deadline or len(self.index.symbols) >= MAX_SYMBOLS or len(self.index.relations) >= MAX_RELATIONS:
            if "上下文索引达到资源上限，剩余文件仅保存文件元数据。" not in self.index.warnings:
                self.index.warnings.append("上下文索引达到资源上限，剩余文件仅保存文件元数据。")
            return
        if tree.root_node.has_error:
            self.syntax_errors += 1
            return
        try:
            FileExtractor(self.index, file_path, language, content, tree).run()
        except RecursionError:
            self.index.warnings.append(f"{file_path} 结构过深，部分上下文未建立。")

    def add_manifest(self, path, text):
        if PurePosixPath(path).name == "go.mod":
            for line in text.splitlines():
                if line.strip().startswith("module "):
                    self.index.go_modules[str(PurePosixPath(path).parent)] = line.strip().split()[1].strip('"')
                    break

    def finish(self):
        types = {}
        for symbol in self.index.symbols:
            if symbol.kind in {"class", "struct", "interface", "enum"}:
                types.setdefault(symbol.qualified_name, []).append(symbol)
        for symbol in self.index.symbols:
            if symbol.language in {"C++", "Go"} and symbol.kind in {"function", "method"}:
                owners = types.get(symbol.qualified_name.rpartition(".")[0], [])
                if len(owners) == 1:
                    symbol.parent_id = owners[0].id
                    symbol.kind = "method"
        if self.syntax_errors:
            self.index.warnings.append(f"{self.syntax_errors} 个语法错误文件未建立符号与数据依赖索引。")
        resolver = Resolver(self.index)
        resolver.resolve_all()
        FlowAnalyzer(self.index, resolver).run()
        return self.index
