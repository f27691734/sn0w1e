"""Independent V2 R0 run, program evidence and execution event stores only."""
from alembic import op
import sqlalchemy as sa

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("agent_v2_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("snapshot_id", sa.String(36), sa.ForeignKey("repository_snapshots.id"), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("state", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('queued','running','paused','incomplete','completed','failed','cancelled')", name="v2_run_status"))
    op.create_index("ix_agent_v2_runs_snapshot_id", "agent_v2_runs", ["snapshot_id"])
    op.create_index("ix_agent_v2_runs_status", "agent_v2_runs", ["status"])
    op.create_table("agent_v2_evidence",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("run_id", sa.String(36), sa.ForeignKey("agent_v2_runs.id"), nullable=False),
        sa.Column("snapshot_id", sa.String(36), sa.ForeignKey("repository_snapshots.id"), nullable=False),
        sa.Column("file_id", sa.String(36), sa.ForeignKey("code_files.id"), nullable=False),
        sa.Column("line", sa.Integer(), nullable=False),
        sa.Column("end_line", sa.Integer(), nullable=False),
        sa.Column("source", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("run_id", "file_id", "line", "end_line", name="uq_v2_evidence_anchor"),
        sa.CheckConstraint("line >= 1 AND end_line >= line", name="v2_evidence_lines"))
    op.create_index("ix_agent_v2_evidence_run_id", "agent_v2_evidence", ["run_id"])
    op.create_table("agent_v2_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("run_id", sa.String(36), sa.ForeignKey("agent_v2_runs.id"), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_agent_v2_events_run_id", "agent_v2_events", ["run_id"])


def downgrade():
    op.drop_table("agent_v2_events")
    op.drop_table("agent_v2_evidence")
    op.drop_table("agent_v2_runs")
