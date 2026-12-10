"""R3 full asset ledger, audit units and lossless byte-window evidence."""
from alembic import op
import sqlalchemy as sa

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("agent_v2_evidence", sa.Column("start_byte", sa.Integer(), nullable=True))
    op.add_column("agent_v2_evidence", sa.Column("end_byte", sa.Integer(), nullable=True))
    evidence = sa.table("agent_v2_evidence", sa.column("id", sa.String()), sa.column("source", sa.JSON()),
        sa.column("start_byte", sa.Integer()), sa.column("end_byte", sa.Integer()))
    connection = op.get_bind()
    for row in connection.execute(sa.select(evidence.c.id, evidence.c.source)).mappings():
        source = row["source"]
        start, end = source.get("start_byte"), source.get("end_byte")
        if not isinstance(start, int) or not isinstance(end, int) or not 0 <= start < end:
            raise RuntimeError("Legacy V2 evidence has invalid byte anchors; repair it before upgrading.")
        connection.execute(evidence.update().where(evidence.c.id == row["id"]).values(start_byte=start, end_byte=end))
    with op.batch_alter_table("agent_v2_evidence") as batch:
        batch.alter_column("start_byte", existing_type=sa.Integer(), nullable=False)
        batch.alter_column("end_byte", existing_type=sa.Integer(), nullable=False)
        batch.drop_constraint("uq_v2_evidence_anchor", type_="unique")
        batch.create_unique_constraint("uq_v2_evidence_bytes", ["run_id", "file_id", "start_byte", "end_byte"])
        batch.create_check_constraint("v2_evidence_bytes", "start_byte >= 0 AND end_byte > start_byte")
    op.create_table("agent_v2_coverage_files",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("run_id", sa.String(36), sa.ForeignKey("agent_v2_runs.id"), nullable=False),
        sa.Column("code_file_id", sa.String(36), sa.ForeignKey("code_files.id"), nullable=True),
        sa.Column("ordinal", sa.Integer(), nullable=False), sa.Column("path", sa.String(512), nullable=False),
        sa.Column("language", sa.String(32)), sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64)), sa.Column("status", sa.String(24), nullable=False),
        sa.Column("reason", sa.String(240)), sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("risk_reasons", sa.JSON(), nullable=False), sa.Column("deep_required", sa.Boolean(), nullable=False),
        sa.UniqueConstraint("run_id", "path", name="uq_v2_coverage_path"),
        sa.CheckConstraint("size_bytes >= 0 AND priority >= 0", name="v2_coverage_bounds"),
        sa.CheckConstraint("status IN ('pending','partial','reviewed','empty','simulated','blocked','failed','excluded','unsupported')", name="v2_coverage_status"))
    op.create_index("ix_agent_v2_coverage_files_run_id", "agent_v2_coverage_files", ["run_id"])
    op.create_table("agent_v2_audit_units",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("coverage_id", sa.String(36), sa.ForeignKey("agent_v2_coverage_files.id"), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False), sa.Column("start_byte", sa.Integer(), nullable=False),
        sa.Column("end_byte", sa.Integer(), nullable=False), sa.Column("status", sa.String(24), nullable=False),
        sa.Column("reason", sa.String(64)), sa.Column("evidence_id", sa.String(36), sa.ForeignKey("agent_v2_evidence.id")),
        sa.Column("result", sa.JSON()), sa.UniqueConstraint("coverage_id", "ordinal", name="uq_v2_unit_ordinal"),
        sa.CheckConstraint("start_byte >= 0 AND end_byte > start_byte", name="v2_unit_bytes"),
        sa.CheckConstraint("status IN ('pending','reviewed','simulated','failed')", name="v2_unit_status"))
    op.create_index("ix_agent_v2_audit_units_coverage_id", "agent_v2_audit_units", ["coverage_id"])


def downgrade():
    connection = op.get_bind()
    duplicate = connection.execute(sa.text("SELECT 1 FROM agent_v2_evidence GROUP BY run_id,file_id,line,end_line HAVING COUNT(*) > 1")).first()
    if duplicate:
        raise RuntimeError("Downgrade would lose distinct byte-window evidence on the same lines; keep this schema and use V1 fallback.")
    op.drop_table("agent_v2_audit_units")
    op.drop_table("agent_v2_coverage_files")
    with op.batch_alter_table("agent_v2_evidence") as batch:
        batch.drop_constraint("uq_v2_evidence_bytes", type_="unique")
        batch.drop_constraint("v2_evidence_bytes", type_="check")
        batch.create_unique_constraint("uq_v2_evidence_anchor", ["run_id", "file_id", "line", "end_line"])
        batch.drop_column("end_byte")
        batch.drop_column("start_byte")
