from dataclasses import dataclass
import hashlib

from .entities import ContextIndex, Flow, new_key
from .resolution import RESOLVED, Resolver
from .security import sink_arguments, source_outputs

MAX_TRACES = 24
MAX_PATH = 32
MAX_FLOWS = 1000
MAX_PASSES = 4
MAX_SINK_TRACES = 256
MAX_SUMMARY_TRACES = 20_000


@dataclass(frozen=True)
class Trace:
    origin: str
    path: tuple[str, ...] = ()


@dataclass(frozen=True)
class SinkTrace:
    sink: str
    trace: Trace


@dataclass
class Summary:
    returns: set[Trace]
    sinks: set[SinkTrace]


class FlowAnalyzer:
    def __init__(self, index: ContextIndex, resolver: Resolver):
        self.index, self.resolver = index, resolver
        self.symbols = {item.id: item for item in index.symbols}
        self.relations = {item.id: item for item in index.relations}
        self.summaries = {key: Summary(set(), set()) for key in index.statements}
        self.limited = False

    def bounded(self, traces):
        values = {item for item in traces if len(item.path) <= MAX_PATH}
        if len(values) != len(traces) or len(values) > MAX_TRACES:
            self.limited = True
        return set(sorted(values, key=lambda item: (item.origin, item.path))[:MAX_TRACES])

    def append(self, traces, relation_id):
        if relation_id is None:
            return traces
        return self.bounded({
            Trace(item.origin, item.path + (relation_id,)) for item in traces
            if not item.path or item.path[-1] != relation_id
        } | {item for item in traces if item.path and item.path[-1] == relation_id})

    def map_trace(self, trace, arguments, call_id):
        if trace.origin.startswith("parameter:"):
            number = int(trace.origin.partition(":")[2])
            inputs = arguments[number] if number < len(arguments) else set()
            return self.bounded({Trace(item.origin, item.path + (call_id,) + trace.path) for item in inputs})
        return self.bounded({Trace(trace.origin, (call_id,) + trace.path)})

    def evaluate(self, expression, state, sinks, depth=0):
        if expression is None or depth > 64:
            return set()
        if expression.kind == "name":
            values = state.get(expression.name)
            if values is None and "." in expression.name:
                values = state.get(expression.name.partition(".")[0], set())
            return self.append(values or set(), expression.relation_id)
        if expression.kind in {"literal", "unknown"}:
            return set()
        arguments = [self.evaluate(child, state, sinks, depth + 1) for child in expression.children]
        if expression.kind != "call":
            return self.bounded(set().union(*arguments)) if arguments else set()
        relation = self.relations.get(expression.relation_id)
        receiver = self.evaluate(expression.receiver, state, sinks, depth + 1) if expression.receiver else set()
        if relation is None:
            return self.bounded(set().union(*arguments)) if arguments else set()
        if relation.security_role == "source":
            sources = {Trace(relation.id, (relation.id,))}
            for position in source_outputs(relation.target_name):
                if position < len(expression.children) and expression.children[position].kind == "name":
                    state[expression.children[position].name] = sources
            return sources
        if relation.security_role == "sink":
            selected = []
            for position in sink_arguments(relation, self.resolver.argument_names.get(relation.id, [])):
                selected.extend(receiver if position == -1 else (arguments[position] if position < len(arguments) else []))
            for trace in self.append(set(selected), relation.id):
                if len(sinks) >= MAX_SINK_TRACES:
                    self.limited = True
                    break
                sinks.add(SinkTrace(relation.id, trace))
        summary = self.summaries.get(relation.target_id) if relation.resolution in RESOLVED else None
        if summary is not None:
            target = self.symbols[relation.target_id]
            offset = self.resolver.receiver_offsets.get(relation.id, 0)
            mapped = [set() for _ in target.parameters]
            if offset:
                mapped[0] = receiver
            positional = offset
            for child, values in zip(expression.children, arguments):
                if child.argument_name:
                    if child.argument_name in target.parameters:
                        mapped[target.parameters.index(child.argument_name)].update(values)
                elif positional < len(mapped):
                    mapped[positional].update(values)
                    positional += 1
            returns = set()
            for trace in summary.returns:
                returns.update(self.map_trace(trace, mapped, relation.id))
            for sink in summary.sinks:
                if sink.trace.origin.startswith("parameter:"):
                    mapped_sinks = self.map_trace(sink.trace, mapped, relation.id)
                    for item in mapped_sinks:
                        if len(sinks) >= MAX_SINK_TRACES:
                            self.limited = True
                            break
                        sinks.add(SinkTrace(sink.sink, item))
            return self.bounded(returns)
        # Unknown transformations retain input dependencies and their call site.
        traces = set().union(*arguments) if arguments else set()
        traces.update(receiver)
        return self.append(traces, relation.id)

    def statements(self, statements, state, returns, sinks):
        for statement in statements:
            if statement.kind == "branch":
                branches = [dict(state)] if statement.include_base else []
                for branch in statement.branches:
                    branch_state = dict(state)
                    terminated = self.statements(branch, branch_state, returns, sinks)
                    if not terminated:
                        branches.append(branch_state)
                if not branches:
                    return True
                names = set().union(*(set(item) for item in branches))
                for name in names:
                    state[name] = self.bounded(set().union(*(item.get(name, set()) for item in branches)))
                continue
            value = self.evaluate(statement.expression, state, sinks)
            if statement.kind in {"assign", "augment"}:
                for name in statement.targets:
                    assigned = value | state.get(name, set()) if statement.kind == "augment" else value
                    state[name] = self.append(assigned, statement.relation_id)
            elif statement.kind == "return":
                returns.update(value)
                return True
        return False

    def run(self):
        converged = False
        for _ in range(MAX_PASSES):
            updated = {}
            summary_traces = 0
            for symbol_id, statements in self.index.statements.items():
                symbol = self.symbols[symbol_id]
                state = {}
                sources = self.index.parameter_sources.get(symbol_id, {})
                for number, name in enumerate(symbol.parameters):
                    if name in sources:
                        state[name] = {Trace(sources[name], (sources[name],))}
                    else:
                        state[name] = {Trace(f"parameter:{number}")}
                returns, sinks = set(), set()
                self.statements(statements, state, returns, sinks)
                updated[symbol_id] = Summary(self.bounded(returns), sinks)
                summary_traces += len(returns) + len(sinks)
                if summary_traces >= MAX_SUMMARY_TRACES:
                    self.limited = True
                    break
            if updated == self.summaries:
                converged = True
                break
            self.summaries = updated
        if not converged:
            self.index.warnings.append("数据流摘要达到 4 轮扩展上限，递归或更深调用可能未完整覆盖。")
        fingerprints = set()
        for summary in self.summaries.values():
            for sink in sorted(summary.sinks, key=lambda item: (item.sink, item.trace.origin, item.trace.path)):
                if sink.trace.origin not in self.relations:
                    continue
                origin = self.relations[sink.trace.origin]
                target = self.relations[sink.sink]
                if origin.security_role != "source":
                    continue
                path = list(dict.fromkeys((origin.id,) + sink.trace.path + (target.id,)))
                fingerprint = hashlib.sha256(f"{origin.id}:{target.id}:{','.join(path)}".encode()).hexdigest()
                if fingerprint in fingerprints:
                    continue
                fingerprints.add(fingerprint)
                if len(self.index.flows) >= MAX_FLOWS:
                    self.limited = True
                    break
                self.index.flows.append(Flow(new_key(), origin.id, target.id, target.source_id,
                                             target.security_category or "unknown", path, fingerprint))
        if self.limited:
            self.index.warnings.append("数据流达到路径、来源数量或 1000 条证据上限，部分依赖未展开。")
