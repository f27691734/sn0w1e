"""Phase 1 durable metadata task ledger; no duplicate business tables."""
from alembic import context,op
import sqlalchemy as sa

revision='0015'
down_revision='0014'
branch_labels=None
depends_on=None


def upgrade():
    op.add_column('security_agent_work_items',sa.Column('recon_state',sa.JSON(),nullable=False,server_default='{}'))


def downgrade():
    connection=op.get_bind()
    rows=connection.execute(sa.text('SELECT recon_state FROM security_agent_work_items')).all()
    import json
    if any((json.loads(row[0]) if isinstance(row[0],str) else row[0]) for row in rows):
        raise RuntimeError('Recon data exists; downgrade would destroy audit records. Keep the schema.')
    target=context.get_revision_argument()
    if target!='0014':
        for table in ('security_agent_artifacts','security_agent_manifests'):
            if connection.execute(sa.text('SELECT 1 FROM '+table+' LIMIT 1')).first():
                raise RuntimeError('Artifact data exists; downgrade would destroy audit records. Keep the schema.')
    if target not in {'0014','0013'}:
        for table in ('security_agent_operations','security_agent_work_items','security_agent_events'):
            if connection.execute(sa.text('SELECT 1 FROM '+table+' LIMIT 1')).first():
                raise RuntimeError('Core data exists; downgrade would destroy audit records. Keep the schema.')
    if target not in {'0014','0013','0012'}:
        for table in ('agent_v2_tasks','agent_v2_claims','agent_v2_challenges','agent_v2_reflections','agent_v2_reports','agent_v2_traces'):
            if connection.execute(sa.text('SELECT 1 FROM '+table+' LIMIT 1')).first():
                raise RuntimeError('Legacy data exists; downgrade would destroy audit records. Keep the schema.')
    with op.batch_alter_table('security_agent_work_items') as batch:batch.drop_column('recon_state')
