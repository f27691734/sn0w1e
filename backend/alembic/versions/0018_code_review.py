"""Persist CodeAgent policy review and human decisions."""
from alembic import context, op
import sqlalchemy as sa

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "code_review_jobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("owner", sa.String(48), nullable=False),
        sa.Column("project", sa.String(120), nullable=False),
        sa.Column("archive_key", sa.String(40), nullable=False),
        sa.Column("archive_hash", sa.String(64), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("stage", sa.String(24), nullable=False),
        sa.Column("created", sa.Integer, nullable=False),
        sa.Column("updated", sa.Integer, nullable=False),
        sa.Column("lease_until", sa.Integer, nullable=False),
        sa.Column("claim", sa.String(36)),
        sa.Column("error", sa.String(80)),
        sa.Column("simulation", sa.Boolean, nullable=False),
        sa.Column("manifest", sa.JSON),
        sa.Column("checkpoint", sa.JSON, nullable=False),
    )
    op.create_index("ix_code_review_jobs_owner", "code_review_jobs", ["owner"])
    op.create_index("ix_code_review_queue", "code_review_jobs", ["status", "created"])
    op.create_table(
        "code_review_decisions",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("code_review_jobs.id"), nullable=False),
        sa.Column("control_id", sa.String(48), nullable=False),
        sa.Column("reviewer", sa.String(48), nullable=False),
        sa.Column("verdict", sa.String(24), nullable=False),
        sa.Column("note", sa.Text, nullable=False),
        sa.Column("created", sa.Integer, nullable=False),
    )
    op.create_index("ix_code_review_decisions_job_id", "code_review_decisions", ["job_id"])


def downgrade():
    if context.is_offline_mode():
        raise RuntimeError("offline downgrade cannot verify CodeAgent review records")
    for table in ("code_review_jobs", "code_review_decisions"):
        if op.get_bind().execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first():
            raise RuntimeError("downgrade would destroy audit records")
    op.drop_table("code_review_decisions")
    op.drop_table("code_review_jobs")
