# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""Test installed revisions and adoption of the released 0.1.0 SQL schema."""

import os
import shutil
import threading
from pathlib import Path
from unittest.mock import MagicMock, Mock
from uuid import uuid4

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect, make_url, text
from sqlalchemy.exc import OperationalError

from mcp_gateway import main, migrate, migrations
from mcp_gateway.config import settings
from mcp_gateway.models import Base

_MYSQL_URL = os.environ.get("MCP_GATEWAY_MIGRATION_MYSQL_URL")
_FIXTURES = Path(__file__).with_name("fixtures")


@pytest.fixture(
    params=[
        "sqlite",
        pytest.param(
            "mysql",
            marks=[
                pytest.mark.integration,
                pytest.mark.skipif(
                    not _MYSQL_URL, reason="Set MCP_GATEWAY_MIGRATION_MYSQL_URL"
                ),
            ],
        ),
    ],
    name="database",
)
def fixture_database(request, tmp_path):
    if request.param == "sqlite":
        engine = create_engine(f"sqlite:///{tmp_path / 'gateway.db'}")
        try:
            yield engine
        finally:
            engine.dispose()
        return

    url = make_url(_MYSQL_URL)
    name = f"gateway_migration_{uuid4().hex}"
    admin = create_engine(url)
    try:
        with admin.begin() as connection:
            connection.exec_driver_sql(f"CREATE DATABASE {name}")
        engine = create_engine(url.set(database=name))
        try:
            yield engine
        finally:
            engine.dispose()
            with admin.begin() as connection:
                connection.exec_driver_sql(f"DROP DATABASE {name}")
    finally:
        admin.dispose()


def _load_release(database):
    fixture = _FIXTURES / f"schema-0.1.0-{database.dialect.name}.sql"
    sql = fixture.read_text(encoding="utf-8").strip().rstrip(";")
    with database.begin() as connection:
        for statement in sql.split(";\n\n"):
            connection.exec_driver_sql(statement)


# Changing a column's type makes SQLite copy the table into a new one.
_ADD_AND_ALTER_COLUMNS = """
    with op.batch_alter_table('users') as batch:
        batch.add_column(sa.Column('test_label', sa.String(50)))
        batch.alter_column('team', type_=sa.String(200), existing_type=sa.String(100))
"""


def _add_test_revision(monkeypatch, tmp_path, upgrade=_ADD_AND_ALTER_COLUMNS):
    """Exercise a pending DDL revision without adding a real schema change."""
    package = Path(migrations.__file__).parent
    scripts = shutil.copytree(package, tmp_path / "migrations")
    config = migrate.alembic_config()
    config.set_main_option("script_location", str(scripts))
    previous = ScriptDirectory.from_config(config).get_current_head()
    (scripts / "versions" / "test_followup.py").write_text(
        "from alembic import op\n"
        "import sqlalchemy as sa\n"
        "revision = 'test_followup'\n"
        f"down_revision = {previous!r}\n"
        f"def upgrade():{upgrade}",
        encoding="utf-8",
    )
    monkeypatch.setattr(migrate, "alembic_config", lambda: config)


def test_fresh_schema_matches_models_and_can_be_verified(database):
    with pytest.raises(migrate.MigrationError, match="unversioned.*migrate"):
        migrate.ensure_schema(database, auto=False)
    assert not inspect(database).get_table_names()

    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=False)

    config = migrate.alembic_config()
    with database.connect() as connection:
        config.attributes["connection"] = connection
        command.check(config)
        inspector = inspect(connection)
        # Cover schema properties that Alembic's model check does not compare.
        for name, table in Base.metadata.tables.items():
            assert inspector.get_pk_constraint(name)["constrained_columns"] == list(
                table.primary_key.columns.keys()
            )
            if database.dialect.name == "mysql":
                options = inspector.get_table_options(name)
                assert (
                    options["mysql_default charset"]
                    == table.dialect_options["mysql"]["charset"]
                )
                assert (
                    options["mysql_collate"]
                    == table.dialect_options["mysql"]["collate"]
                )


def test_release_database_upgrades_through_pending_revision(
    database, monkeypatch, tmp_path
):
    _load_release(database)
    with database.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO users (id, username, email, team) "
            "VALUES (12, 'alice', 'alice@example.com', 'data')"
        )
        connection.exec_driver_sql(
            "INSERT INTO oauth_tokens (id, user_id, service, access_token_encrypted) "
            "VALUES (23, 12, 'catalog', 'encrypted token')"
        )
        connection.exec_driver_sql(
            "INSERT INTO audit_logs (id, user_id, username, service, tool_name, method, status) "
            "VALUES (34, 12, 'alice', 'catalog', 'list', 'tools/call', 'success')"
        )

    _add_test_revision(monkeypatch, tmp_path)
    with pytest.raises(migrate.MigrationError, match="unversioned.*migrate"):
        migrate.ensure_schema(database, auto=False)
    assert "alembic_version" not in inspect(database).get_table_names()

    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=True)
    migrate.ensure_schema(database, auto=False)
    with database.connect() as connection:
        assert (
            connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            == "test_followup"
        )
        assert connection.execute(
            text("SELECT id, email, team, test_label FROM users")
        ).one() == (12, "alice@example.com", "data", None)
        assert connection.execute(
            text("SELECT id, user_id, access_token_encrypted FROM oauth_tokens")
        ).one() == (23, 12, "encrypted token")
        assert connection.execute(
            text("SELECT id, user_id, status FROM audit_logs")
        ).one() == (34, 12, "success")


def test_failed_sqlite_revision_leaves_no_partial_changes(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'gateway.db'}")
    try:
        migrate.ensure_schema(engine, auto=True)
        tables = set(inspect(engine).get_table_names())
        # pysqlite would commit DDL that comes before any DML at once.
        _add_test_revision(
            monkeypatch,
            tmp_path,
            "\n    op.create_table('test_table', sa.Column('id', sa.Integer, primary_key=True))"
            + _ADD_AND_ALTER_COLUMNS
            + "    op.execute('SELECT * FROM missing_table')\n",
        )
        with pytest.raises(OperationalError, match="missing_table"):
            migrate.ensure_schema(engine, auto=True)

        inspector = inspect(engine)
        assert set(inspector.get_table_names()) == tables
        assert "test_label" not in {c["name"] for c in inspector.get_columns("users")}
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one()
                == "gateway_0_1_0"
            )
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "legacy_schema, problem",
    [
        ("partial", "Missing tables: audit_logs"),
        ("changed", "remove_column users unexpected"),
    ],
)
def test_mismatched_unversioned_schema_is_not_stamped(database, legacy_schema, problem):
    if legacy_schema == "changed":
        _load_release(database)
        ddl = "ALTER TABLE users ADD COLUMN unexpected INTEGER"
    else:
        ddl = "CREATE TABLE users (id INTEGER PRIMARY KEY)"

    with database.begin() as connection:
        connection.exec_driver_sql(ddl)
    with pytest.raises(
        migrate.MigrationError, match="Unversioned gateway database"
    ) as e:
        migrate.ensure_schema(database, auto=True)
    assert problem in str(e.value)
    assert "alembic_version" not in inspect(database).get_table_names()


@pytest.mark.parametrize("auto", [False, True])
def test_unknown_revision_is_rejected(database, auto):
    migrate.ensure_schema(database, auto=True)
    with database.begin() as connection:
        connection.exec_driver_sql("UPDATE alembic_version SET version_num = 'unknown'")
    with pytest.raises(migrate.MigrationError, match="revision unknown"):
        migrate.ensure_schema(database, auto=auto)


async def test_verify_mode_stops_startup_before_using_a_pending_database(
    tmp_path, monkeypatch
):
    engine = create_engine(f"sqlite:///{tmp_path / 'pending.db'}")
    migrate.ensure_schema(engine, auto=True)
    _add_test_revision(monkeypatch, tmp_path)
    monkeypatch.setattr(main, "engine", engine)
    monkeypatch.setattr(settings, "DATABASE_MIGRATION_MODE", "verify")
    register = Mock()
    monkeypatch.setattr(main, "register_gravitino_mcp", register)
    try:
        with pytest.raises(
            migrate.MigrationError, match="expected test_followup.*migrate"
        ):
            async with main.lifespan(main.app):
                pytest.fail("Startup completed with a pending migration")
    finally:
        engine.dispose()
    register.assert_not_called()


def test_concurrent_startups_migrate_once(tmp_path):
    url = f"sqlite:///{tmp_path / 'shared.db'}"
    engines = [create_engine(url) for _ in range(4)]
    errors = []

    def migrate_database(database):
        try:
            migrate.ensure_schema(database, auto=True)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            errors.append(exc)

    threads = [threading.Thread(target=migrate_database, args=(e,)) for e in engines]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert not errors
        migrate.ensure_schema(engines[0], auto=False)
    finally:
        for database in engines:
            database.dispose()


def test_mysql_lock_timeout_stops_the_migration():
    connection = MagicMock()
    connection.dialect.name = "mysql"
    connection.execute.return_value.scalar.return_value = 0
    with pytest.raises(migrate.MigrationError, match="migration lock"):
        with migrate._exclusive(connection):  # pylint: disable=protected-access
            pytest.fail("The lock was not acquired")
