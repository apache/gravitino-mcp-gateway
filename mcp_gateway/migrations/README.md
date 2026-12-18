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
directory contains one revision chain for SQLite and MySQL. The first revision
captures the schema from the 0.1.0 release. Add a new revision when changing a
shipped schema.

## Author a revision

Run these commands from the repository root with the gateway's settings
pointing at a disposable database. Apply the existing revisions before
generating a candidate.

```sh
uv run python -m mcp_gateway.migrate
uv run alembic -c mcp_gateway/migrations/alembic.ini revision --autogenerate -m "describe the change"
```

Alembic names new files with a timestamp, revision ID, and description.
Autogeneration skips writing a file if the models match the schema. Review each
candidate for data preservation and compatibility with SQLite and MySQL.
For changes that need backfills or special handling, edit the generated
`upgrade()` and `downgrade()` functions before testing.

Apply the new revision to the disposable database and confirm the models match.

```sh
uv run python -m mcp_gateway.migrate
uv run alembic -c mcp_gateway/migrations/alembic.ini check
```

For deployed databases, follow the
[database setup and upgrade guide](../../docs/gravitino-mcp-gateway.md#database-setup-and-upgrades).
