""" repository context symbols relations and flows """
from alembic import op
import sqlalchemy as sa


revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.add_column(sa.Column('column', sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column('end_column', sa.Integer(), nullable=True))

    op.create_table('code_symbols',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('snapshot_id', sa.String(length=36), nullable=False),
        sa.Column('file_id', sa.String(length=36), nullable=False),
        sa.Column('parent_id', sa.String(length=36), nullable=True),
        sa.Column('name', sa.String(length=256), nullable=False),
        sa.Column('qualified_name', sa.String(length=2048), nullable=False),
        sa.Column('module', sa.String(length=512), nullable=False),
        sa.Column('language', sa.String(length=32), nullable=False),
        sa.Column('kind', sa.String(length=24), nullable=False),
        sa.Column('signature', sa.String(length=1000), nullable=False),
        sa.Column('column', sa.Integer(), nullable=False),
        sa.Column('end_column', sa.Integer(), nullable=False),
        sa.Column('line', sa.Integer(), nullable=False),
        sa.Column('end_line', sa.Integer(), nullable=False),
        sa.Column('start_byte', sa.Integer(), nullable=False),
        sa.Column('end_byte', sa.Integer(), nullable=False),
        sa.Column('parameters', sa.JSON(), nullable=False),
        sa.Column('parameter_types', sa.JSON(), nullable=False),
        sa.Column('is_definition', sa.Boolean(), nullable=False),
        sa.Column('is_static', sa.Boolean(), nullable=False),
        sa.CheckConstraint('start_byte >= 0 AND end_byte >= start_byte AND line >= 1 AND end_line >= line', name='code_symbol_range'),
        sa.ForeignKeyConstraint(['file_id'], ['code_files.id'], ),
        sa.ForeignKeyConstraint(['parent_id'], ['code_symbols.id'], name='fk_code_symbol_parent'),
        sa.ForeignKeyConstraint(['snapshot_id'], ['repository_snapshots.id'], ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('file_id', 'start_byte', 'kind', name='uq_code_symbol_location')
    )
    with op.batch_alter_table('code_symbols', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_code_symbols_file_id'), ['file_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_symbols_kind'), ['kind'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_symbols_name'), ['name'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_symbols_parent_id'), ['parent_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_symbols_snapshot_id'), ['snapshot_id'], unique=False)

    op.create_table('code_relations',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('snapshot_id', sa.String(length=36), nullable=False),
        sa.Column('file_id', sa.String(length=36), nullable=False),
        sa.Column('source_id', sa.String(length=36), nullable=False),
        sa.Column('target_id', sa.String(length=36), nullable=True),
        sa.Column('target_name', sa.String(length=512), nullable=False),
        sa.Column('kind', sa.String(length=24), nullable=False),
        sa.Column('resolution', sa.String(length=32), nullable=False),
        sa.Column('candidates', sa.JSON(), nullable=False),
        sa.Column('security_role', sa.String(length=24), nullable=True),
        sa.Column('security_category', sa.String(length=32), nullable=True),
        sa.Column('line', sa.Integer(), nullable=False),
        sa.Column('column', sa.Integer(), nullable=False),
        sa.Column('end_line', sa.Integer(), nullable=False),
        sa.Column('start_byte', sa.Integer(), nullable=False),
        sa.Column('end_byte', sa.Integer(), nullable=False),
        sa.CheckConstraint('start_byte >= 0 AND end_byte >= start_byte AND line >= 1', name='code_relation_range'),
        sa.ForeignKeyConstraint(['file_id'], ['code_files.id'], ),
        sa.ForeignKeyConstraint(['snapshot_id'], ['repository_snapshots.id'], ),
        sa.ForeignKeyConstraint(['source_id'], ['code_symbols.id'], name='fk_code_relation_source'),
        sa.ForeignKeyConstraint(['target_id'], ['code_symbols.id'], name='fk_code_relation_target'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('code_relations', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_code_relations_file_id'), ['file_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_relations_kind'), ['kind'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_relations_resolution'), ['resolution'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_relations_security_role'), ['security_role'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_relations_snapshot_id'), ['snapshot_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_relations_source_id'), ['source_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_relations_target_id'), ['target_id'], unique=False)

    op.create_table('data_flows',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('snapshot_id', sa.String(length=36), nullable=False),
        sa.Column('source_id', sa.String(length=36), nullable=False),
        sa.Column('sink_id', sa.String(length=36), nullable=False),
        sa.Column('symbol_id', sa.String(length=36), nullable=False),
        sa.Column('category', sa.String(length=32), nullable=False),
        sa.Column('path', sa.JSON(), nullable=False),
        sa.Column('fingerprint', sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(['sink_id'], ['code_relations.id'], name='fk_data_flow_sink'),
        sa.ForeignKeyConstraint(['snapshot_id'], ['repository_snapshots.id'], ),
        sa.ForeignKeyConstraint(['source_id'], ['code_relations.id'], name='fk_data_flow_source'),
        sa.ForeignKeyConstraint(['symbol_id'], ['code_symbols.id'], ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('snapshot_id', 'fingerprint', name='uq_data_flow_fingerprint')
    )
    with op.batch_alter_table('data_flows', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_data_flows_sink_id'), ['sink_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_data_flows_snapshot_id'), ['snapshot_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_data_flows_source_id'), ['source_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_data_flows_symbol_id'), ['symbol_id'], unique=False)

    with op.batch_alter_table('scan_jobs', schema=None) as batch_op:
        batch_op.add_column(sa.Column('context_status', sa.String(length=24), server_default='not_indexed', nullable=False))
        batch_op.add_column(sa.Column('context_summary', sa.JSON(), server_default='{}', nullable=False))



def downgrade():
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_column('end_column')
        batch_op.drop_column('column')

    with op.batch_alter_table('scan_jobs', schema=None) as batch_op:
        batch_op.drop_column('context_summary')
        batch_op.drop_column('context_status')

    with op.batch_alter_table('data_flows', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_data_flows_symbol_id'))
        batch_op.drop_index(batch_op.f('ix_data_flows_source_id'))
        batch_op.drop_index(batch_op.f('ix_data_flows_snapshot_id'))
        batch_op.drop_index(batch_op.f('ix_data_flows_sink_id'))

    op.drop_table('data_flows')
    with op.batch_alter_table('code_relations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_code_relations_target_id'))
        batch_op.drop_index(batch_op.f('ix_code_relations_source_id'))
        batch_op.drop_index(batch_op.f('ix_code_relations_snapshot_id'))
        batch_op.drop_index(batch_op.f('ix_code_relations_security_role'))
        batch_op.drop_index(batch_op.f('ix_code_relations_resolution'))
        batch_op.drop_index(batch_op.f('ix_code_relations_kind'))
        batch_op.drop_index(batch_op.f('ix_code_relations_file_id'))

    op.drop_table('code_relations')
    with op.batch_alter_table('code_symbols', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_code_symbols_snapshot_id'))
        batch_op.drop_index(batch_op.f('ix_code_symbols_parent_id'))
        batch_op.drop_index(batch_op.f('ix_code_symbols_name'))
        batch_op.drop_index(batch_op.f('ix_code_symbols_kind'))
        batch_op.drop_index(batch_op.f('ix_code_symbols_file_id'))

    op.drop_table('code_symbols')
