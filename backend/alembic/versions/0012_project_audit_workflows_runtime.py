"""R4–R7: used workflow tasks/checkpoints, claims, reviews, reports and traces."""
from alembic import op
import sqlalchemy as sa

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def ref(name, table, nullable=False):
    return sa.Column(name, sa.String(36), sa.ForeignKey(table + ".id"), nullable=nullable)


def upgrade():
    op.create_table("agent_v2_tasks",
        sa.Column("id", sa.String(36), primary_key=True), ref("run_id", "agent_v2_runs"),
        sa.Column("key", sa.String(200), nullable=False), sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("status", sa.String(24), nullable=False), sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False), sa.Column("checkpoint", sa.JSON(), nullable=False),
        sa.Column("checkpoint_revision", sa.Integer(), nullable=False), sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False), sa.Column("owner", sa.String(36)),
        sa.Column("lease_until", sa.DateTime(timezone=True)), sa.Column("error_code", sa.String(64)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("run_id", "key", name="uq_v2_task_key"),
        sa.CheckConstraint("status IN ('pending','running','completed','failed','cancelled')", name="v2_task_status"),
        sa.CheckConstraint("attempts >= 0 AND generation >= 0 AND checkpoint_revision >= 0", name="v2_task_counters"))
    for column in ("run_id", "kind", "status", "lease_until"):
        op.create_index("ix_agent_v2_tasks_" + column, "agent_v2_tasks", [column])
    op.create_table("agent_v2_claims",
        sa.Column("id", sa.String(36), primary_key=True), ref("run_id", "agent_v2_runs"), ref("task_id", "agent_v2_tasks"),
        sa.Column("claim", sa.JSON(), nullable=False), sa.Column("paths", sa.JSON(), nullable=False),
        sa.Column("cvss", sa.JSON()), ref("finding_id", "findings", True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.UniqueConstraint("task_id"))
    for column in ("run_id", "finding_id"):
        op.create_index("ix_agent_v2_claims_" + column, "agent_v2_claims", [column])
    op.create_table("agent_v2_challenges",
        sa.Column("id", sa.String(36), primary_key=True), ref("run_id", "agent_v2_runs"), ref("claim_id", "agent_v2_claims"),
        ref("task_id", "agent_v2_tasks"), sa.Column("result", sa.JSON(), nullable=False),
        sa.UniqueConstraint("claim_id"), sa.UniqueConstraint("task_id"))
    op.create_index("ix_agent_v2_challenges_run_id", "agent_v2_challenges", ["run_id"])
    op.create_table("agent_v2_reflections",
        sa.Column("id", sa.String(36), primary_key=True), ref("run_id", "agent_v2_runs"),
        sa.Column("cluster_id", sa.String(64), nullable=False), ref("task_id", "agent_v2_tasks"),
        sa.Column("claim_ids", sa.JSON(), nullable=False), sa.Column("result", sa.JSON(), nullable=False),
        sa.UniqueConstraint("task_id"), sa.UniqueConstraint("run_id", "cluster_id", name="uq_v2_reflection_cluster"))
    op.create_index("ix_agent_v2_reflections_run_id", "agent_v2_reflections", ["run_id"])
    op.create_table("agent_v2_reports",
        sa.Column("id", sa.String(36), primary_key=True), ref("run_id", "agent_v2_runs"),
        sa.Column("kind", sa.String(24), nullable=False), sa.Column("result_version", sa.String(80), nullable=False), sa.Column("document", sa.JSON(), nullable=False),
        sa.Column("storage_key", sa.String(80), nullable=False), sa.Column("artifacts", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("run_id", "kind", "result_version", name="uq_v2_report_version"),
        sa.CheckConstraint("kind IN ('vulnerability','compliance')", name="v2_report_kind"))
    op.create_index("ix_agent_v2_reports_run_id", "agent_v2_reports", ["run_id"])
    op.create_table("agent_v2_traces",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True), ref("run_id", "agent_v2_runs"),
        ref("task_id", "agent_v2_tasks"), sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False), sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    for column in ("run_id", "task_id"):
        op.create_index("ix_agent_v2_traces_" + column, "agent_v2_traces", [column])


def downgrade():
    # Operational rollback uses V1 selection; schema rollback is deliberately
    # refused when any R4–R7 audit evidence/results would be destroyed.
    connection = op.get_bind()
    for table in ("agent_v2_tasks", "agent_v2_claims", "agent_v2_challenges", "agent_v2_reflections", "agent_v2_reports", "agent_v2_traces"):
        if connection.execute(sa.text("SELECT 1 FROM " + table + " LIMIT 1")).first():
            raise RuntimeError("R4–R7 data exists. Keep the schema and select V1; downgrade would destroy audit records.")
    for table in ("agent_v2_traces", "agent_v2_reports", "agent_v2_reflections", "agent_v2_challenges", "agent_v2_claims", "agent_v2_tasks"):
        op.drop_table(table)
