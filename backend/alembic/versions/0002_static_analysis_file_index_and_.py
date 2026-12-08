""" static analysis file index and normalized findings """
import json

from alembic import op
import sqlalchemy as sa


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


# Frozen rule definitions for this schema revision.
RULES = json.loads(r'''[
  {
    "id": "python-weak-hash",
    "version": "1",
    "title": "使用弱摘要算法",
    "languages": [
      "python"
    ],
    "severity": "medium",
    "analysis_kind": "standards",
    "finding_type": "weak_crypto",
    "confidence": 0.95,
    "cwe": "CWE-327",
    "description": "发现 MD5 或 SHA-1 调用，需结合用途检查密码学安全要求。",
    "recommendation": "安全敏感用途使用 SHA-256 等受认可算法，密码存储使用带盐的专用口令哈希。"
  },
  {
    "id": "python-hardcoded-secret",
    "version": "1",
    "title": "疑似硬编码凭据",
    "languages": [
      "python"
    ],
    "severity": "medium",
    "analysis_kind": "standards",
    "finding_type": "hardcoded_secret",
    "confidence": 0.7,
    "cwe": "CWE-798",
    "description": "敏感变量被赋予字符串常量，需人工确认是否为真实凭据。",
    "recommendation": "通过受控配置或密钥管理系统注入真实凭据，并轮换已泄露凭据。"
  },
  {
    "id": "python-shell-command",
    "version": "1",
    "title": "子进程调用启用 Shell",
    "languages": [
      "python"
    ],
    "severity": "high",
    "analysis_kind": "discovery",
    "finding_type": "command_injection",
    "confidence": 0.7,
    "cwe": "CWE-78",
    "description": "发现启用 shell=True 的子进程调用，需检查命令内容是否受外部输入控制。",
    "recommendation": "使用参数数组并关闭 Shell，必要时对可执行程序和参数实行允许列表。"
  },
  {
    "id": "python-dynamic-sql",
    "version": "1",
    "title": "SQL 调用使用字符串拼接",
    "languages": [
      "python"
    ],
    "severity": "high",
    "analysis_kind": "discovery",
    "finding_type": "sql_injection",
    "confidence": 0.65,
    "cwe": "CWE-89",
    "description": "SQL 执行参数包含字符串拼接，需检查参与拼接的输入。",
    "recommendation": "采用数据库驱动的参数化查询，将查询结构与参数值分别传递。"
  },
  {
    "id": "python-pickle-loads",
    "version": "1",
    "title": "使用 Pickle 反序列化",
    "languages": [
      "python"
    ],
    "severity": "high",
    "analysis_kind": "discovery",
    "finding_type": "deserialization",
    "confidence": 0.7,
    "cwe": "CWE-502",
    "description": "发现 Pickle 反序列化调用，需确认数据来源和信任边界。",
    "recommendation": "外部数据使用经 Schema 校验的 JSON 等格式，限制可接受的数据结构。"
  },
  {
    "id": "java-weak-hash",
    "version": "1",
    "title": "Java 使用弱摘要算法",
    "languages": [
      "java"
    ],
    "severity": "medium",
    "analysis_kind": "standards",
    "finding_type": "weak_crypto",
    "confidence": 0.95,
    "cwe": "CWE-327",
    "description": "发现 MD5 或 SHA-1 摘要算法配置。",
    "recommendation": "安全敏感用途使用 SHA-256 等受认可算法，密码存储使用专用口令哈希。"
  },
  {
    "id": "java-runtime-exec",
    "version": "1",
    "title": "Java 外部命令执行",
    "languages": [
      "java"
    ],
    "severity": "high",
    "analysis_kind": "discovery",
    "finding_type": "command_injection",
    "confidence": 0.65,
    "cwe": "CWE-78",
    "description": "发现 Runtime.exec 调用，需检查命令来源及参数约束。",
    "recommendation": "限制可执行程序和参数，避免由外部输入组成可执行命令。"
  },
  {
    "id": "java-object-deserialization",
    "version": "1",
    "title": "Java 对象反序列化",
    "languages": [
      "java"
    ],
    "severity": "high",
    "analysis_kind": "discovery",
    "finding_type": "deserialization",
    "confidence": 0.65,
    "cwe": "CWE-502",
    "description": "发现 ObjectInputStream.readObject，需检查数据来源及类型限制。",
    "recommendation": "使用明确的数据 Schema，必要时配置严格的 ObjectInputFilter。"
  },
  {
    "id": "go-insecure-tls",
    "version": "1",
    "title": "Go TLS 跳过证书验证",
    "languages": [
      "go"
    ],
    "severity": "medium",
    "analysis_kind": "standards",
    "finding_type": "insecure_configuration",
    "confidence": 0.95,
    "cwe": "CWE-295",
    "description": "TLS 配置启用 InsecureSkipVerify，连接可能无法验证对端身份。",
    "recommendation": "保持证书校验并配置受信任 CA 和正确的服务名称。"
  },
  {
    "id": "go-shell-command",
    "version": "1",
    "title": "Go 通过 Shell 执行命令",
    "languages": [
      "go"
    ],
    "severity": "high",
    "analysis_kind": "discovery",
    "finding_type": "command_injection",
    "confidence": 0.7,
    "cwe": "CWE-78",
    "description": "发现通过 sh 或 bash 执行命令字符串，需检查外部输入是否参与命令构造。",
    "recommendation": "使用明确的程序和独立参数，限制允许的命令及输入。"
  },
  {
    "id": "c-unsafe-copy",
    "version": "1",
    "title": "C/C++ 使用缺少边界约束的复制 API",
    "languages": [
      "c",
      "cpp"
    ],
    "severity": "medium",
    "analysis_kind": "standards",
    "finding_type": "dangerous_api",
    "confidence": 0.9,
    "cwe": "CWE-120",
    "description": "发现 strcpy、strcat 或 gets 调用，需检查目标缓冲区容量和输入长度。",
    "recommendation": "显式校验容量与长度，并使用适合目标平台的有界字符串处理方法。"
  },
  {
    "id": "c-shell-command",
    "version": "1",
    "title": "C/C++ 执行系统命令",
    "languages": [
      "c",
      "cpp"
    ],
    "severity": "high",
    "analysis_kind": "discovery",
    "finding_type": "command_injection",
    "confidence": 0.65,
    "cwe": "CWE-78",
    "description": "发现 system 或 popen 调用，需检查命令字符串是否受外部输入影响。",
    "recommendation": "避免拼接 Shell 命令，限制可执行程序、参数及环境。"
  }
]''')

def upgrade():
    op.create_table('security_rules',
        sa.Column('id', sa.String(length=80), nullable=False),
        sa.Column('version', sa.String(length=24), nullable=False),
        sa.Column('title', sa.String(length=160), nullable=False),
        sa.Column('analysis_kind', sa.String(length=32), nullable=False),
        sa.Column('languages', sa.JSON(), nullable=False),
        sa.Column('finding_type', sa.String(length=64), nullable=False),
        sa.Column('severity', sa.Enum('low', 'medium', 'high', 'critical', name='severity', native_enum=False, create_constraint=True), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=False),
        sa.Column('cwe', sa.String(length=32), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('recommendation', sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_table('code_files',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('snapshot_id', sa.String(length=36), nullable=False),
        sa.Column('file_path', sa.String(length=512), nullable=False),
        sa.Column('language', sa.String(length=32), nullable=True),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('size_bytes', sa.Integer(), nullable=False),
        sa.Column('line_count', sa.Integer(), nullable=False),
        sa.Column('parse_status', sa.String(length=32), nullable=False),
        sa.Column('reason', sa.String(length=240), nullable=True),
        sa.Column('root_type', sa.String(length=64), nullable=True),
        sa.Column('named_node_count', sa.Integer(), nullable=True),
        sa.Column('parse_error_count', sa.Integer(), nullable=False),
        sa.CheckConstraint('size_bytes >= 0 AND line_count >= 0', name='code_file_size_range'),
        sa.ForeignKeyConstraint(['snapshot_id'], ['repository_snapshots.id'], ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('snapshot_id', 'file_path', name='uq_code_file_snapshot_path')
    )
    with op.batch_alter_table('code_files', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_code_files_language'), ['language'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_files_parse_status'), ['parse_status'], unique=False)
        batch_op.create_index(batch_op.f('ix_code_files_snapshot_id'), ['snapshot_id'], unique=False)

    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.add_column(sa.Column('engine', sa.String(length=32), server_default='mock', nullable=False))
        batch_op.add_column(sa.Column('analysis_kind', sa.String(length=32), server_default='discovery', nullable=False))
        batch_op.add_column(sa.Column('rule_id', sa.String(length=80), nullable=True))
        batch_op.add_column(sa.Column('cwe', sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column('fingerprint', sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column('end_line', sa.Integer(), nullable=True))
        batch_op.create_index(batch_op.f('ix_findings_rule_id'), ['rule_id'], unique=False)
        batch_op.create_unique_constraint('uq_finding_job_fingerprint', ['job_id', 'fingerprint'])
        batch_op.create_foreign_key('fk_findings_rule_id', 'security_rules', ['rule_id'], ['id'])

    with op.batch_alter_table('scan_jobs', schema=None) as batch_op:
        batch_op.add_column(sa.Column('scanner', sa.Enum('static', 'mock', name='scannerkind', native_enum=False, create_constraint=True), server_default='mock', nullable=False))
        batch_op.add_column(sa.Column('technologies', sa.JSON(), server_default='[]', nullable=False))
        batch_op.add_column(sa.Column('warnings', sa.JSON(), server_default='[]', nullable=False))

    op.execute("UPDATE findings SET end_line = line")
    op.execute("UPDATE findings SET analysis_kind = 'standards' WHERE finding_type = 'mock_standard'")
    rule_table = sa.table(
        "security_rules",
        sa.column("id", sa.String()), sa.column("version", sa.String()),
        sa.column("title", sa.String()), sa.column("analysis_kind", sa.String()),
        sa.column("languages", sa.JSON()), sa.column("finding_type", sa.String()),
        sa.column("severity", sa.String()), sa.column("confidence", sa.Float()),
        sa.column("cwe", sa.String()), sa.column("description", sa.Text()),
        sa.column("recommendation", sa.Text()),
    )
    op.bulk_insert(rule_table, RULES)


def downgrade():
    with op.batch_alter_table('scan_jobs', schema=None) as batch_op:
        batch_op.drop_column('warnings')
        batch_op.drop_column('technologies')
        batch_op.drop_constraint('scannerkind', type_='check')
        batch_op.drop_column('scanner')

    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_constraint('fk_findings_rule_id', type_='foreignkey')
        batch_op.drop_constraint('uq_finding_job_fingerprint', type_='unique')
        batch_op.drop_index(batch_op.f('ix_findings_rule_id'))
        batch_op.drop_column('end_line')
        batch_op.drop_column('fingerprint')
        batch_op.drop_column('cwe')
        batch_op.drop_column('rule_id')
        batch_op.drop_column('analysis_kind')
        batch_op.drop_column('engine')

    with op.batch_alter_table('code_files', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_code_files_snapshot_id'))
        batch_op.drop_index(batch_op.f('ix_code_files_parse_status'))
        batch_op.drop_index(batch_op.f('ix_code_files_language'))

    op.drop_table('code_files')
    op.drop_table('security_rules')
