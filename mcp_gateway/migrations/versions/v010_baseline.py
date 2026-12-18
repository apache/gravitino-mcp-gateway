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

"""Frozen Apache Gravitino MCP Gateway 0.1.0 schema (tag v0.1.0)."""

import sqlalchemy as sa
from alembic import op

# Alembic looks up these attributes by name.
# pylint: disable=invalid-name
revision = "gateway_0_1_0"
down_revision = None
branch_labels = None
depends_on = None
# pylint: enable=invalid-name

# This metadata belongs to the revision. The gateway's live models will evolve.
# Python-side ORM defaults from the release did not create database defaults.
metadata = sa.MetaData()


sa.Table(
    "users",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("username", sa.String(length=255), nullable=False),
    sa.Column("email", sa.String(length=255), nullable=False),
    sa.Column("full_name", sa.String(length=255)),
    sa.Column("is_active", sa.Boolean()),
    sa.Column("is_admin", sa.Boolean()),
    sa.Column("is_service_account", sa.Boolean()),
    sa.Column("team", sa.String(length=100)),
    sa.Column("created_at", sa.DateTime()),
    sa.UniqueConstraint("email"),
    sa.Index("ix_users_id", "id"),
    sa.Index("ix_users_username", "username", unique=True),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

sa.Table(
    "audit_logs",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
    sa.Column("username", sa.String(length=255), nullable=False),
    sa.Column("service", sa.String(length=100), nullable=False),
    sa.Column("tool_name", sa.String(length=255), nullable=False),
    sa.Column("method", sa.String(length=50), nullable=False),
    sa.Column("request_params", sa.JSON()),
    sa.Column("request_headers", sa.JSON()),
    sa.Column("response_data", sa.JSON()),
    sa.Column("status", sa.String(length=50), nullable=False),
    sa.Column("error_message", sa.Text()),
    sa.Column("duration_ms", sa.Integer()),
    sa.Column("ip_address", sa.String(length=50)),
    sa.Column("user_agent", sa.String(length=500)),
    sa.Column("created_at", sa.DateTime()),
    sa.Index("ix_audit_logs_created_at", "created_at"),
    sa.Index("ix_audit_logs_id", "id"),
    sa.Index("ix_audit_logs_service", "service"),
    sa.Index("ix_audit_logs_status", "status"),
    sa.Index("ix_audit_logs_tool_name", "tool_name"),
    sa.Index("ix_audit_logs_user_id", "user_id"),
    sa.Index("ix_audit_logs_username", "username"),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

sa.Table(
    "device_codes",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("device_code", sa.String(length=255), nullable=False),
    sa.Column("user_code", sa.String(length=20), nullable=False),
    sa.Column("client_id", sa.String(length=255), nullable=False),
    sa.Column("requested_from", sa.String(length=45)),
    sa.Column("requested_by_agent", sa.String(length=255)),
    sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id")),
    sa.Column("expires_at", sa.DateTime(), nullable=False),
    sa.Column("approved", sa.Boolean()),
    sa.Column("denied", sa.Boolean()),
    sa.Column("approval_csrf", sa.String(length=255)),
    sa.Column("approval_csrf_user_id", sa.Integer(), sa.ForeignKey("users.id")),
    sa.Column("created_at", sa.DateTime()),
    sa.Index("ix_device_codes_device_code", "device_code", unique=True),
    sa.Index("ix_device_codes_id", "id"),
    sa.Index("ix_device_codes_user_code", "user_code", unique=True),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

sa.Table(
    "mcp_catalog",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("service_id", sa.String(length=100), nullable=False),
    sa.Column("name", sa.String(length=255), nullable=False),
    sa.Column("description", sa.Text()),
    sa.Column("icon", sa.String(length=50)),
    sa.Column("mcp_url", sa.String(length=500), nullable=False),
    sa.Column("audience", sa.String(length=255)),
    sa.Column("oauth_client_id", sa.String(length=255)),
    sa.Column("oauth_client_secret_encrypted", sa.Text()),
    sa.Column("oauth_metadata_url", sa.String(length=500)),
    sa.Column("oauth_scopes", sa.String(length=500)),
    sa.Column("auto_sso_enabled", sa.Boolean()),
    sa.Column("category", sa.String(length=100)),
    sa.Column("is_active", sa.Boolean()),
    sa.Column("admin_only", sa.Boolean()),
    sa.Column("requires_approval", sa.Boolean(), nullable=False),
    sa.Column("auth_type", sa.String(length=20)),
    sa.Column("service_auth_type", sa.String(length=30)),
    sa.Column("basic_auth_username", sa.String(length=255)),
    sa.Column("basic_auth_password_encrypted", sa.Text()),
    sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id")),
    sa.Column("created_at", sa.DateTime()),
    sa.Column("updated_at", sa.DateTime()),
    sa.Index("ix_mcp_catalog_id", "id"),
    sa.Index("ix_mcp_catalog_service_id", "service_id", unique=True),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

sa.Table(
    "oauth_states",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("state", sa.String(length=255), nullable=False),
    sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
    sa.Column("service", sa.String(length=100), nullable=False),
    sa.Column("created_at", sa.DateTime(), nullable=False),
    sa.Column("expires_at", sa.DateTime(), nullable=False),
    sa.Index("ix_oauth_states_id", "id"),
    sa.Index("ix_oauth_states_state", "state", unique=True),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

sa.Table(
    "oauth_tokens",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
    sa.Column("service", sa.String(length=100), nullable=False),
    sa.Column("access_token_encrypted", sa.Text(), nullable=False),
    sa.Column("refresh_token_encrypted", sa.Text()),
    sa.Column("expires_at", sa.DateTime()),
    sa.Column("created_at", sa.DateTime()),
    sa.Column("updated_at", sa.DateTime()),
    sa.UniqueConstraint("user_id", "service", name="unique_user_service_token"),
    sa.Index("ix_oauth_tokens_id", "id"),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

sa.Table(
    "service_account_credentials",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column(
        "service_account_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False
    ),
    sa.Column("provider", sa.String(length=100), nullable=False),
    sa.Column("service_account_name", sa.String(length=255), nullable=False),
    sa.Column("additional_config", sa.JSON()),
    sa.Column("allowed_services", sa.JSON(), nullable=False),
    sa.Column("created_at", sa.DateTime()),
    sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
    sa.Index("ix_service_account_credentials_id", "id"),
    sa.Index(
        "ix_service_account_credentials_service_account_name",
        "service_account_name",
        unique=True,
    ),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

sa.Table(
    "slack_token_approvals",
    metadata,
    sa.Column("id", sa.String(length=36), primary_key=True),
    sa.Column(
        "requesting_sa_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False
    ),
    sa.Column("slack_user_id", sa.String(length=100), nullable=False),
    sa.Column("app_name", sa.String(length=255), nullable=False),
    sa.Column("status", sa.String(length=20)),
    sa.Column("expires_at", sa.DateTime(), nullable=False),
    sa.Column("created_at", sa.DateTime()),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

sa.Table(
    "mcp_access_requests",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
    sa.Column("mcp_id", sa.Integer(), sa.ForeignKey("mcp_catalog.id"), nullable=False),
    sa.Column("justification", sa.Text()),
    sa.Column("status", sa.String(length=20)),
    sa.Column("admin_notes", sa.Text()),
    sa.Column("requested_at", sa.DateTime()),
    sa.Column("reviewed_at", sa.DateTime()),
    sa.Column("reviewed_by", sa.Integer(), sa.ForeignKey("users.id")),
    sa.Index("ix_mcp_access_requests_id", "id"),
    sa.Index("ix_mcp_access_requests_mcp_id", "mcp_id"),
    sa.Index("ix_mcp_access_requests_requested_at", "requested_at"),
    sa.Index("ix_mcp_access_requests_status", "status"),
    sa.Index("ix_mcp_access_requests_user_id", "user_id"),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)

sa.Table(
    "mcp_user_permissions",
    metadata,
    sa.Column("id", sa.Integer(), primary_key=True),
    sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
    sa.Column("mcp_id", sa.Integer(), sa.ForeignKey("mcp_catalog.id"), nullable=False),
    sa.Column("granted_by", sa.Integer(), sa.ForeignKey("users.id")),
    sa.Column("granted_at", sa.DateTime()),
    sa.Column("expires_at", sa.DateTime()),
    sa.UniqueConstraint("user_id", "mcp_id", name="unique_user_mcp_permission"),
    sa.Index("ix_mcp_user_permissions_id", "id"),
    sa.Index("ix_mcp_user_permissions_mcp_id", "mcp_id"),
    sa.Index("ix_mcp_user_permissions_user_id", "user_id"),
    mysql_charset="utf8mb4",
    mysql_collate="utf8mb4_unicode_ci",
)


def upgrade() -> None:
    """Create the released schema in dependency order."""
    connection = op.get_bind()
    for table in metadata.sorted_tables:
        table.create(connection)


def downgrade() -> None:
    """Remove the gateway schema and all of its data."""
    connection = op.get_bind()
    for table in reversed(metadata.sorted_tables):
        table.drop(connection)
