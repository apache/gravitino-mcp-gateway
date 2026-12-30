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

"""add client_id to audit_logs

Revision ID: d4acac815405
Revises: gateway_0_1_0
Create Date: 2026-12-29 13:41:23.652266
"""

import sqlalchemy as sa
from alembic import op

# Alembic looks up these attributes by name.
# pylint: disable=invalid-name
revision = "d4acac815405"
down_revision = "gateway_0_1_0"
branch_labels = None
depends_on = None
# pylint: enable=invalid-name


def upgrade() -> None:
    """Apply the schema change."""
    client_id_type = (
        sa.String(length=255)
        .with_variant(sa.String(length=255, collation="utf8mb4_bin"), "mysql")
        .with_variant(sa.String(length=255, collation="utf8mb4_bin"), "mariadb")
    )
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.add_column(sa.Column("client_id", client_id_type, nullable=True))
        batch_op.create_index(
            batch_op.f("ix_audit_logs_client_id"), ["client_id"], unique=False
        )


def downgrade() -> None:
    """Reverse the schema change."""
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_audit_logs_client_id"))
        batch_op.drop_column("client_id")
