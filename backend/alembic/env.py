from alembic import context
from sqlalchemy import create_engine

from app import models
from app.code_review import models as code_review_models
from app.persistence import retired_schema  # Historical tables, no retired runtime imports.
from app.security_agent import models as security_agent_models
from app.db import database_url


def run_online():
    engine = create_engine(database_url())
    with engine.connect() as connection:
        context.configure(
            connection=connection, target_metadata=models.Base.metadata,
            render_as_batch=connection.dialect.name == "sqlite",
        )
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    context.configure(url=database_url(), target_metadata=models.Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    run_online()
