"""Add project inventories, durable audit work and report findings."""
import sqlalchemy as sa
from alembic import context, op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def identity():
    return (
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("code_review_jobs.id"), nullable=False),
    )


def upgrade():
    op.add_column("code_review_decisions", sa.Column("rating", sa.JSON()))
    op.create_table("code_review_modules", *identity(),
                    sa.Column("label", sa.String(512), nullable=False),
                    sa.Column("profile", sa.JSON(), nullable=False),
                    sa.Column("plan", sa.JSON()))
    op.create_table("code_review_files", *identity(),
                    sa.Column("module_id", sa.String(36), sa.ForeignKey("code_review_modules.id"), nullable=False),
                    sa.Column("path", sa.String(512), nullable=False),
                    sa.Column("status", sa.String(24), nullable=False),
                    sa.Column("reason", sa.String(80)),
                    sa.Column("size", sa.Integer(), nullable=False),
                    sa.Column("language", sa.String(32)),
                    sa.Column("sha256", sa.String(64)),
                    sa.Column("lines", sa.Integer()))
    op.create_table("code_review_units", *identity(),
                    sa.Column("file_id", sa.String(36), sa.ForeignKey("code_review_files.id"), nullable=False),
                    sa.Column("start", sa.Integer(), nullable=False),
                    sa.Column("end", sa.Integer(), nullable=False),
                    sa.Column("status", sa.String(24), nullable=False),
                    sa.Column("reason", sa.String(80)),
                    sa.Column("assessment", sa.JSON()),
                    sa.Column("challenge", sa.JSON()))
    op.create_table("code_review_findings", *identity(),
                    sa.Column("unit_id", sa.String(36), sa.ForeignKey("code_review_units.id"), nullable=False),
                    sa.Column("disposition", sa.String(24), nullable=False),
                    sa.Column("result", sa.JSON(), nullable=False))
    for table in ("modules", "files", "units", "findings"):
        op.create_index(f"ix_code_review_{table}_job_id", f"code_review_{table}", ["job_id"])
    for table, column in (("files", "module_id"), ("units", "file_id"), ("findings", "unit_id")):
        op.create_index(f"ix_code_review_{table}_{column}", f"code_review_{table}", [column])
    for table in ("files", "units"):
        op.create_index(f"ix_review_{table}_status", f"code_review_{table}", ["job_id", "status"])


def downgrade():
    tables = ("code_review_findings", "code_review_units", "code_review_files", "code_review_modules")
    if context.is_offline_mode() or any(
        op.get_bind().execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first() for table in tables
    ):
        raise RuntimeError("downgrade would destroy audit records or requires an online check")
    if op.get_bind().execute(sa.text(
        "SELECT 1 FROM code_review_jobs WHERE checkpoint IS NOT NULL"
    )).first():
        # Existing manual jobs remain valid on the previous version. An automatic
        # job waiting for its first file inventory also needs the new workflow.
        import json
        rows = op.get_bind().execute(sa.text("SELECT checkpoint FROM code_review_jobs"))
        for (state,) in rows:
            if (json.loads(state) if isinstance(state, str) else state).get("mode") == "project":
                raise RuntimeError("downgrade would destroy audit records")
    if op.get_bind().execute(sa.text(
        "SELECT 1 FROM code_review_decisions WHERE rating IS NOT NULL LIMIT 1"
    )).first():
        raise RuntimeError("downgrade would destroy audit ratings")
    for table in tables:
        op.drop_table(table)
    op.drop_column("code_review_decisions", "rating")

