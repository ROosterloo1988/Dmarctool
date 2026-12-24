"""Engine / session factory."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from dmarc.config import Settings, get_settings


class DatabaseConfigError(RuntimeError):
    pass


def use_managed_identity(engine: Engine, token_provider) -> None:
    """Every new connection signs in with a fresh Entra token as its password.

    PostgreSQL checks the password only when a connection opens, so pooled connections keep working
    after the token expires. MSAL caches the token and renews it in time.
    """
    @event.listens_for(engine, "do_connect")
    def _token_as_password(dialect, conn_rec, cargs, cparams):
        cparams["password"] = token_provider()


def new_engine(url: str | None = None, settings: Settings | None = None, token_provider=None, **kwargs) -> Engine:
    settings = settings or get_settings()
    engine = create_engine(url or settings.database_url, **kwargs)
    if settings.database_auth == "managed_identity":
        if token_provider is None:
            if not settings.database_managed_identity_client_id:
                raise DatabaseConfigError("DMARC_DATABASE_AUTH=managed_identity needs "
                                          "DMARC_DATABASE_MANAGED_IDENTITY_CLIENT_ID")
            from dmarc.identity import POSTGRES_RESOURCE, ManagedIdentityToken

            token_provider = ManagedIdentityToken(settings.database_managed_identity_client_id, POSTGRES_RESOURCE)
        use_managed_identity(engine, token_provider)
    return engine


def create_database_if_missing(url: str | None = None, settings: Settings | None = None,
                               token_provider=None) -> bool:
    """Create the database of ``url`` when it does not exist yet; True when it was created.

    Connects to the maintenance database ``postgres`` with the same credentials. Meant for Azure
    Database for PostgreSQL with a managed identity: the identity creates the database itself, so it
    owns it (and its ``public`` schema) without a manual SQL step.
    """
    from sqlalchemy.engine import make_url

    settings = settings or get_settings()
    target = make_url(url or settings.database_url)
    name = target.database
    if not name:
        raise DatabaseConfigError("the database URL has no database name")
    engine = new_engine(target.set(database="postgres").render_as_string(hide_password=False), settings,
                        token_provider, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as conn:
            if conn.execute(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": name}).scalar():
                return False
            quoted = conn.dialect.identifier_preparer.quote(name)
            conn.exec_driver_sql(f"CREATE DATABASE {quoted}")
            return True
    finally:
        engine.dispose()


@lru_cache
def get_engine(url: str | None = None) -> Engine:
    return new_engine(url, pool_pre_ping=True)


def make_sessionmaker(engine: Engine | None = None) -> sessionmaker[Session]:
    return sessionmaker(bind=engine or get_engine(), expire_on_commit=False)


@contextmanager
def session_scope(engine: Engine | None = None) -> Iterator[Session]:
    session = make_sessionmaker(engine)()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
