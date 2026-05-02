from sqlalchemy import create_engine
from sqlalchemy.orm import scoped_session, sessionmaker, declarative_base
import os

Base = declarative_base()
_engine = None
db_session = None


def init_db(app):
    global _engine, db_session

    _engine = create_engine(
        app.config["DATABASE_URL"],
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
    )

    session_factory = sessionmaker(bind=_engine)
    db_session = scoped_session(session_factory)

    Base.query = db_session.query_property()

    @app.teardown_appcontext
    def shutdown_session(exception=None):
        db_session.remove()


def get_engine():
    return _engine
