"""Artifact revisions, validated manifests and resumable repair state."""
from alembic import context, op
import sqlalchemy as sa

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("security_agent_work_items", sa.Column("artifact_state", sa.JSON(), nullable=False, server_default="{}"))
    op.create_table("security_agent_artifacts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("operation_id", sa.String(36), sa.ForeignKey("security_agent_operations.id"), nullable=False),
        sa.Column("work_id", sa.String(36), sa.ForeignKey("security_agent_work_items.id"), nullable=False),
        sa.Column("phase", sa.Integer(), nullable=False), sa.Column("path", sa.String(200), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False), sa.Column("status", sa.String(16), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False), sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False), sa.Column("reference_ids", sa.JSON(), nullable=False),
        sa.Column("errors", sa.JSON(), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("operation_id", "phase", "path", "revision", name="uq_security_artifact_revision"),
        sa.CheckConstraint("status IN ('draft','invalid','validated')", name="security_artifact_status"),
        sa.CheckConstraint("revision >= 1 AND size_bytes > 0 AND size_bytes <= 1048576", name="security_artifact_size"))
    for name in ("operation_id", "work_id", "status"):
        op.create_index("ix_security_agent_artifacts_" + name, "security_agent_artifacts", [name])
    op.create_table("security_agent_manifests", sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("operation_id", sa.String(36), sa.ForeignKey("security_agent_operations.id"), nullable=False),
        sa.Column("work_id", sa.String(36), sa.ForeignKey("security_agent_work_items.id"), nullable=False, unique=True),
        sa.Column("phase", sa.Integer(), nullable=False), sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("operation_id", "phase", name="uq_security_artifact_manifest"))
    op.create_index("ix_security_agent_manifests_operation_id", "security_agent_manifests", ["operation_id"])


def downgrade():
    connection = op.get_bind()
    for table in ("security_agent_artifacts", "security_agent_manifests"):
        if connection.execute(sa.text("SELECT 1 FROM " + table + " LIMIT 1")).first():
            raise RuntimeError("Artifact data exists; downgrade would destroy audit records. Keep the schema.")
    target = context.get_revision_argument()
    if target != "0013":
        for table in ("security_agent_operations", "security_agent_work_items", "security_agent_events"):
            if connection.execute(sa.text("SELECT 1 FROM " + table + " LIMIT 1")).first():
                raise RuntimeError("Core data exists; downgrade would destroy audit records. Keep the schema.")
    if target not in {"0013", "0012"}:
        for table in ("agent_v2_tasks", "agent_v2_claims", "agent_v2_challenges", "agent_v2_reflections", "agent_v2_reports", "agent_v2_traces"):
            if connection.execute(sa.text("SELECT 1 FROM " + table + " LIMIT 1")).first():
                raise RuntimeError("Legacy data exists; downgrade would destroy audit records. Keep the schema.")
    op.drop_table("security_agent_manifests")
    op.drop_table("security_agent_artifacts")
    with op.batch_alter_table("security_agent_work_items") as batch:
        batch.drop_column("artifact_state")
