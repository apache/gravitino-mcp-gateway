<!--
  Licensed to the Apache Software Foundation (ASF) under one
  or more contributor license agreements.  See the NOTICE file
  distributed with this work for additional information
  regarding copyright ownership.  The ASF licenses this file
  to you under the Apache License, Version 2.0 (the
  "License"); you may not use this file except in compliance
  with the License.  You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing,
  software distributed under the License is distributed on an
  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
  KIND, either express or implied.  See the License for the
  specific language governing permissions and limitations
  under the License.
-->

# Database migrations

Alembic configuration and the revision template live here. The `versions/`
directory contains one revision chain for SQLite, MySQL, MariaDB and PostgreSQL.
The first revision captures the schema from the 0.1.0 release. Add a new revision
when changing a shipped schema. The table `mcp_gateway_alembic_version` records a
database's revision.

## Author a revision

Run these commands from the repository root with the gateway's settings
pointing at a disposable database. Apply the existing revisions before
generating a candidate.

```sh
uv run python -m mcp_gateway.migrate
uv run alembic -c mcp_gateway/migrations/alembic.ini revision --autogenerate -m "describe the change"
```

Autogeneration ignores tables that no model has, because other applications can
share the database. To drop a gateway table whose model you removed, name it:

```sh
uv run alembic -c mcp_gateway/migrations/alembic.ini -x remove-table=old_table revision --autogenerate -m "drop old_table"
```

Alembic names new files with a timestamp, revision ID, and description.
Autogeneration skips writing a file if the models match the schema. Review each
candidate for data preservation and compatibility with every supported database.
For changes that need backfills or special handling, edit the generated
`upgrade()` and `downgrade()` functions before testing.

On SQLite, changing or dropping a column rebuilds its table, which loses any index
on an expression, such as `lower(email)`. Create it again in the revision.

Then format the file, which Alembic doesn't do, and remove any import it doesn't
use. CI checks revisions with black, isort and pylint, like the rest of the code.

```sh
uvx black==26.5.1 mcp_gateway/migrations
uvx isort==9.0.0 mcp_gateway/migrations
uv run pylint mcp_gateway/migrations
```

Apply the new revision to the disposable database and confirm the models match.

```sh
uv run python -m mcp_gateway.migrate
uv run alembic -c mcp_gateway/migrations/alembic.ini check
```

## Keep one chain

Each revision names the one before it in `down_revision`. Alembic generates the
revision IDs; keep them.

- Don't change a revision that has been merged, because databases may already
  record it. Add another one.
- If another revision was merged while yours was in review, rebase and set your
  `down_revision` to its ID. Two revisions that follow the same one stop every
  migration.

For deployed databases, follow the
[database setup and upgrade guide](../../docs/gravitino-mcp-gateway.md#database-setup-and-upgrades).
