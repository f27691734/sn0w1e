"""Phase 3 coverage, evidence and candidate ledger on the existing work row."""

import json
from alembic import context, op
import sqlalchemy as sa

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "security_agent_work_items",
        sa.Column("audit_state", sa.JSON(), nullable=False, server_default="{}"),
    )


def downgrade():
    rows = (
        op.get_bind()
        .execute(sa.text("SELECT audit_state FROM security_agent_work_items"))
        .all()
    )
    if any((json.loads(row[0]) if isinstance(row[0], str) else row[0]) for row in rows):
        raise RuntimeError(
            "Audit data exists; downgrade would destroy audit records. Keep the schema."
        )
    # Check downstream guards before this revision changes any schema. A
    # multi-revision downgrade must not partially remove columns before an
    # older revision refuses to destroy retained audit records.
    target = context.get_revision_argument()
    connection = op.get_bind()
    if target != "0016":
        threat = connection.execute(
            sa.text("SELECT threat_state FROM security_agent_work_items")
        ).all()
        if any(
            (json.loads(row[0]) if isinstance(row[0], str) else row[0])
            for row in threat
        ):
            raise RuntimeError(
                "Threat data exists; downgrade would destroy audit records. Keep the schema."
            )
    if target not in {"0016", "0015"}:
        recon = connection.execute(
            sa.text("SELECT recon_state FROM security_agent_work_items")
        ).all()
        if any(
            (json.loads(row[0]) if isinstance(row[0], str) else row[0]) for row in recon
        ):
            raise RuntimeError(
                "Recon data exists; downgrade would destroy audit records. Keep the schema."
            )
    groups = [
        (
            {"0016", "0015", "0014"},
            ("security_agent_artifacts", "security_agent_manifests"),
        ),
        (
            {"0016", "0015", "0014", "0013"},
            (
                "security_agent_operations",
                "security_agent_work_items",
                "security_agent_events",
            ),
        ),
        (
            {"0016", "0015", "0014", "0013", "0012"},
            (
                "agent_v2_tasks",
                "agent_v2_claims",
                "agent_v2_challenges",
                "agent_v2_reflections",
                "agent_v2_reports",
                "agent_v2_traces",
            ),
        ),
    ]
    for allowed, tables in groups:
        if target not in allowed:
            for table in tables:
                if connection.execute(
                    sa.text("SELECT 1 FROM " + table + " LIMIT 1")
                ).first():
                    raise RuntimeError(
                        "Audit data exists; downgrade would destroy audit records. Keep the schema."
                    )
    with op.batch_alter_table("security_agent_work_items") as batch:
        batch.drop_column("audit_state")
