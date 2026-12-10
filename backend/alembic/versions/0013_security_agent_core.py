"""Independent Security Agent Core: operations, leased sessions and events."""
from alembic import context, op
import sqlalchemy as sa

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("security_agent_operations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("snapshot_id", sa.String(36), sa.ForeignKey("repository_snapshots.id"), nullable=False),
        sa.Column("status", sa.String(40), nullable=False), sa.Column("state", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_security_agent_operations_snapshot_id", "security_agent_operations", ["snapshot_id"])
    op.create_index("ix_security_agent_operations_status", "security_agent_operations", ["status"])
    op.create_table("security_agent_work_items",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("operation_id", sa.String(36), sa.ForeignKey("security_agent_operations.id"), nullable=False),
        sa.Column("phase", sa.Integer(), nullable=False), sa.Column("session_id", sa.String(36), nullable=False, unique=True),
        sa.Column("status", sa.String(40), nullable=False), sa.Column("checkpoint", sa.JSON(), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False), sa.Column("recoveries", sa.Integer(), nullable=False),
        sa.Column("active_seconds", sa.Float(), nullable=False), sa.Column("owner", sa.String(36)),
        sa.Column("lease_until", sa.DateTime(timezone=True)), sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("operation_id", "phase", name="uq_security_agent_phase"),
        sa.CheckConstraint("phase BETWEEN 1 AND 3", name="security_agent_active_phase"),
        sa.CheckConstraint("generation >= 0 AND recoveries >= 0", name="security_agent_work_counters"))
    op.create_index("ix_security_agent_work_items_operation_id", "security_agent_work_items", ["operation_id"])
    op.create_index("ix_security_agent_work_items_status", "security_agent_work_items", ["status"])
    op.create_table("security_agent_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("operation_id", sa.String(36), sa.ForeignKey("security_agent_operations.id"), nullable=False),
        sa.Column("session_id", sa.String(36), nullable=False), sa.Column("phase", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(48), nullable=False), sa.Column("private", sa.Boolean(), nullable=False),
        sa.Column("simulation", sa.Boolean(), nullable=False), sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_security_agent_events_operation_id", "security_agent_events", ["operation_id"])


def downgrade():
    connection = op.get_bind()
    tables = ("security_agent_events", "security_agent_work_items", "security_agent_operations")
    for name in tables:
        if connection.execute(sa.text("SELECT 1 FROM " + name + " LIMIT 1")).first():
            raise RuntimeError("Security Agent data exists; downgrade would destroy audit records. Keep the schema.")
    # SQLite DDL can commit before a lower migration refuses a destructive
    # downgrade. Preflight the existing R4-R7 guard before dropping our tables.
    if context.get_revision_argument() != "0012":
        for name in ("agent_v2_tasks", "agent_v2_claims", "agent_v2_challenges", "agent_v2_reflections", "agent_v2_reports", "agent_v2_traces"):
            if connection.execute(sa.text("SELECT 1 FROM " + name + " LIMIT 1")).first():
                raise RuntimeError("Legacy Agent data exists; downgrade would destroy audit records. Keep the schema.")
    for name in tables:
        op.drop_table(name)
