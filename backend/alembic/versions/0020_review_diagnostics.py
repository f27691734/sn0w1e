"""Add the attempt ledger and optional human classifications without changing old decisions."""
import sqlalchemy as sa
from alembic import context, op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("code_review_calls",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("code_review_jobs.id"), nullable=False),
        sa.Column("unit_id", sa.String(48)),
        sa.Column("stage", sa.String(24), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("started", sa.Integer(), nullable=False),
        sa.Column("elapsed_ms", sa.Integer()),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("error", sa.String(96)),
        sa.Column("metrics", sa.JSON(), nullable=False))
    op.create_index("ix_review_call_timeline", "code_review_calls", ["job_id", "started"])
    for name in ("nature", "feedback", "review_seconds"):
        op.add_column("code_review_decisions", sa.Column(name, sa.Integer() if name == "review_seconds" else sa.String(24)))


def downgrade():
    if context.is_offline_mode() or any(op.get_bind().execute(sa.text(q)).first() for q in (
        "SELECT 1 FROM code_review_calls LIMIT 1",
        "SELECT 1 FROM code_review_decisions WHERE nature IS NOT NULL OR feedback IS NOT NULL OR review_seconds IS NOT NULL LIMIT 1"
    )):
        raise RuntimeError("downgrade would destroy audit records")
    op.drop_table("code_review_calls")
    for name in ("nature", "feedback", "review_seconds"):
        op.drop_column("code_review_decisions", name)
