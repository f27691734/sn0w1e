""" authorized isolated verification runs and events """
from alembic import op
import sqlalchemy as sa


revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('verification_runs',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('finding_id', sa.String(length=36), nullable=False),
        sa.Column('job_id', sa.String(length=36), nullable=False),
        sa.Column('review_id', sa.String(length=36), nullable=False),
        sa.Column('active_finding_key', sa.String(length=36), nullable=True),
        sa.Column('active_environment_key', sa.String(length=64), nullable=True),
        sa.Column('environment_id', sa.String(length=64), nullable=False),
        sa.Column('environment_name', sa.String(length=120), nullable=False),
        sa.Column('case_id', sa.String(length=64), nullable=False),
        sa.Column('mode', sa.String(length=24), nullable=False),
        sa.Column('status', sa.String(length=24), nullable=False),
        sa.Column('outcome', sa.String(length=32), nullable=True),
        sa.Column('authorization_reference', sa.String(length=200), nullable=False),
        sa.Column('authorization_note', sa.String(length=1000), nullable=False),
        sa.Column('configuration_sha256', sa.String(length=64), nullable=False),
        sa.Column('repository_sha256', sa.String(length=64), nullable=False),
        sa.Column('request_sha256', sa.String(length=64), nullable=True),
        sa.Column('response_sha256', sa.String(length=64), nullable=True),
        sa.Column('evidence', sa.JSON(), nullable=False),
        sa.Column('summary', sa.Text(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['finding_id'], ['findings.id'], ),
        sa.ForeignKeyConstraint(['job_id'], ['scan_jobs.id'], ),
        sa.ForeignKeyConstraint(['review_id'], ['finding_reviews.id'], ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('active_environment_key'),
        sa.UniqueConstraint('active_finding_key')
    )
    with op.batch_alter_table('verification_runs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_verification_runs_created_at'), ['created_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_verification_runs_finding_id'), ['finding_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_verification_runs_job_id'), ['job_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_verification_runs_status'), ['status'], unique=False)

    op.create_table('verification_events',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('run_id', sa.String(length=36), nullable=False),
        sa.Column('event', sa.String(length=48), nullable=False),
        sa.Column('message', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['run_id'], ['verification_runs.id'], ),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('verification_events', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_verification_events_run_id'), ['run_id'], unique=False)



def downgrade():
    with op.batch_alter_table('verification_events', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_verification_events_run_id'))

    op.drop_table('verification_events')
    with op.batch_alter_table('verification_runs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_verification_runs_status'))
        batch_op.drop_index(batch_op.f('ix_verification_runs_job_id'))
        batch_op.drop_index(batch_op.f('ix_verification_runs_finding_id'))
        batch_op.drop_index(batch_op.f('ix_verification_runs_created_at'))

    op.drop_table('verification_runs')
