from dataclasses import asdict

from ..models import CodeRelation, CodeSymbol, DataFlow


def save_context(session, job, files, context):
    file_ids = {item.file_path: item.id for item in files}
    symbols = []
    parents = {}
    for symbol in context.symbols:
        attributes = asdict(symbol)
        attributes.pop("decorator_names")
        attributes["file_id"] = file_ids[attributes.pop("file_path")]
        parents[symbol.id] = attributes.pop("parent_id")
        stored = CodeSymbol(snapshot_id=job.snapshot_id, parent_id=None, **attributes)
        session.add(stored)
        symbols.append(stored)
    session.flush()
    for symbol in symbols:
        symbol.parent_id = parents[symbol.id]
    session.flush()
    for relation in context.relations:
        attributes = asdict(relation)
        attributes["file_id"] = file_ids[attributes.pop("file_path")]
        session.add(CodeRelation(snapshot_id=job.snapshot_id, **attributes))
    session.flush()
    session.add_all(DataFlow(snapshot_id=job.snapshot_id, **asdict(item)) for item in context.flows)
    job.context_status = "partial" if context.warnings else "indexed"
    job.context_summary = {
        "symbols": len(context.symbols), "relations": len(context.relations),
        "calls": sum(item.kind == "call" for item in context.relations),
        "resolved_calls": sum(item.kind == "call" and item.target_id is not None for item in context.relations),
        "references": sum(item.kind == "reference" for item in context.relations),
        "security_markers": sum(item.security_role is not None for item in context.relations),
        "flows": len(context.flows), "version": "1",
    }
