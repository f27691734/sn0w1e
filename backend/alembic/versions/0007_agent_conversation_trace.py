"""Opt-in, bounded local Agent conversation traces."""
from alembic import op
import sqlalchemy as sa

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("agent_runs") as batch:
        batch.add_column(sa.Column("trace_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("trace_bytes", sa.Integer(), nullable=False, server_default="0"))
        batch.add_column(sa.Column("trace_truncated", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_table("agent_traces",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("run_id", sa.String(36), sa.ForeignKey("agent_runs.id"), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("model_call", sa.Integer(), nullable=True),
        sa.Column("tool_call_id", sa.String(200), nullable=True),
        sa.Column("tool_name", sa.String(100), nullable=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("payload_bytes", sa.Integer(), nullable=False),
        sa.Column("truncated", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_agent_traces_run_id", "agent_traces", ["run_id"])


def downgrade():
    op.drop_index("ix_agent_traces_run_id", table_name="agent_traces")
    op.drop_table("agent_traces")
    with op.batch_alter_table("agent_runs") as batch:
        batch.drop_column("trace_truncated")
        batch.drop_column("trace_bytes")
        batch.drop_column("trace_enabled")
