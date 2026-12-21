-- Licensed to the Apache Software Foundation (ASF) under one
-- or more contributor license agreements.  See the NOTICE file
-- distributed with this work for additional information
-- regarding copyright ownership.  The ASF licenses this file
-- to you under the Apache License, Version 2.0 (the
-- "License"); you may not use this file except in compliance
-- with the License.  You may obtain a copy of the License at
--
--   http://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing,
-- software distributed under the License is distributed on an
-- "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
-- KIND, either express or implied.  See the License for the
-- specific language governing permissions and limitations
-- under the License.

-- DDL emitted by SQLAlchemy for the models at upstream tag v0.1.0.

CREATE TABLE users (
	id INTEGER NOT NULL AUTO_INCREMENT,
	username VARCHAR(255) NOT NULL,
	email VARCHAR(255) NOT NULL,
	full_name VARCHAR(255),
	is_active BOOL,
	is_admin BOOL,
	is_service_account BOOL,
	team VARCHAR(100),
	created_at DATETIME,
	PRIMARY KEY (id),
	UNIQUE (email)
)CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE INDEX ix_users_id ON users (id);

CREATE UNIQUE INDEX ix_users_username ON users (username);

CREATE TABLE audit_logs (
	id INTEGER NOT NULL AUTO_INCREMENT,
	user_id INTEGER NOT NULL,
	username VARCHAR(255) NOT NULL,
	service VARCHAR(100) NOT NULL,
	tool_name VARCHAR(255) NOT NULL,
	method VARCHAR(50) NOT NULL,
	request_params JSON,
	request_headers JSON,
	response_data JSON,
	status VARCHAR(50) NOT NULL,
	error_message TEXT,
	duration_ms INTEGER,
	ip_address VARCHAR(50),
	user_agent VARCHAR(500),
	created_at DATETIME,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES users (id)
)CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE INDEX ix_audit_logs_created_at ON audit_logs (created_at);

CREATE INDEX ix_audit_logs_id ON audit_logs (id);

CREATE INDEX ix_audit_logs_service ON audit_logs (service);

CREATE INDEX ix_audit_logs_status ON audit_logs (status);

CREATE INDEX ix_audit_logs_tool_name ON audit_logs (tool_name);

CREATE INDEX ix_audit_logs_user_id ON audit_logs (user_id);

CREATE INDEX ix_audit_logs_username ON audit_logs (username);

CREATE TABLE device_codes (
	id INTEGER NOT NULL AUTO_INCREMENT,
	device_code VARCHAR(255) NOT NULL,
	user_code VARCHAR(20) NOT NULL,
	client_id VARCHAR(255) NOT NULL,
	requested_from VARCHAR(45),
	requested_by_agent VARCHAR(255),
	user_id INTEGER,
	expires_at DATETIME NOT NULL,
	approved BOOL,
	denied BOOL,
	approval_csrf VARCHAR(255),
	approval_csrf_user_id INTEGER,
	created_at DATETIME,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES users (id),
	FOREIGN KEY(approval_csrf_user_id) REFERENCES users (id)
)CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE UNIQUE INDEX ix_device_codes_device_code ON device_codes (device_code);

CREATE INDEX ix_device_codes_id ON device_codes (id);

CREATE UNIQUE INDEX ix_device_codes_user_code ON device_codes (user_code);

CREATE TABLE mcp_catalog (
	id INTEGER NOT NULL AUTO_INCREMENT,
	service_id VARCHAR(100) NOT NULL,
	name VARCHAR(255) NOT NULL,
	description TEXT,
	icon VARCHAR(50),
	mcp_url VARCHAR(500) NOT NULL,
	audience VARCHAR(255),
	oauth_client_id VARCHAR(255),
	oauth_client_secret_encrypted TEXT,
	oauth_metadata_url VARCHAR(500),
	oauth_scopes VARCHAR(500),
	auto_sso_enabled BOOL,
	category VARCHAR(100),
	is_active BOOL,
	admin_only BOOL,
	requires_approval BOOL NOT NULL,
	auth_type VARCHAR(20),
	service_auth_type VARCHAR(30),
	basic_auth_username VARCHAR(255),
	basic_auth_password_encrypted TEXT,
	created_by INTEGER,
	created_at DATETIME,
	updated_at DATETIME,
	PRIMARY KEY (id),
	FOREIGN KEY(created_by) REFERENCES users (id)
)CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE INDEX ix_mcp_catalog_id ON mcp_catalog (id);

CREATE UNIQUE INDEX ix_mcp_catalog_service_id ON mcp_catalog (service_id);

CREATE TABLE oauth_states (
	id INTEGER NOT NULL AUTO_INCREMENT,
	state VARCHAR(255) NOT NULL,
	user_id INTEGER NOT NULL,
	service VARCHAR(100) NOT NULL,
	created_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES users (id)
)CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE INDEX ix_oauth_states_id ON oauth_states (id);

CREATE UNIQUE INDEX ix_oauth_states_state ON oauth_states (state);

CREATE TABLE oauth_tokens (
	id INTEGER NOT NULL AUTO_INCREMENT,
	user_id INTEGER NOT NULL,
	service VARCHAR(100) NOT NULL,
	access_token_encrypted TEXT NOT NULL,
	refresh_token_encrypted TEXT,
	expires_at DATETIME,
	created_at DATETIME,
	updated_at DATETIME,
	PRIMARY KEY (id),
	CONSTRAINT unique_user_service_token UNIQUE (user_id, service),
	FOREIGN KEY(user_id) REFERENCES users (id)
)CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE INDEX ix_oauth_tokens_id ON oauth_tokens (id);

CREATE TABLE service_account_credentials (
	id INTEGER NOT NULL AUTO_INCREMENT,
	service_account_id INTEGER NOT NULL,
	provider VARCHAR(100) NOT NULL,
	service_account_name VARCHAR(255) NOT NULL,
	additional_config JSON,
	allowed_services JSON NOT NULL,
	created_at DATETIME,
	created_by INTEGER NOT NULL,
	PRIMARY KEY (id),
	FOREIGN KEY(service_account_id) REFERENCES users (id),
	FOREIGN KEY(created_by) REFERENCES users (id)
)CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE INDEX ix_service_account_credentials_id ON service_account_credentials (id);

CREATE UNIQUE INDEX ix_service_account_credentials_service_account_name ON service_account_credentials (service_account_name);

CREATE TABLE slack_token_approvals (
	id VARCHAR(36) NOT NULL,
	requesting_sa_id INTEGER NOT NULL,
	slack_user_id VARCHAR(100) NOT NULL,
	app_name VARCHAR(255) NOT NULL,
	status VARCHAR(20),
	expires_at DATETIME NOT NULL,
	created_at DATETIME,
	PRIMARY KEY (id),
	FOREIGN KEY(requesting_sa_id) REFERENCES users (id)
)CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE TABLE mcp_access_requests (
	id INTEGER NOT NULL AUTO_INCREMENT,
	user_id INTEGER NOT NULL,
	mcp_id INTEGER NOT NULL,
	justification TEXT,
	status VARCHAR(20),
	admin_notes TEXT,
	requested_at DATETIME,
	reviewed_at DATETIME,
	reviewed_by INTEGER,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES users (id),
	FOREIGN KEY(mcp_id) REFERENCES mcp_catalog (id),
	FOREIGN KEY(reviewed_by) REFERENCES users (id)
)CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE INDEX ix_mcp_access_requests_id ON mcp_access_requests (id);

CREATE INDEX ix_mcp_access_requests_mcp_id ON mcp_access_requests (mcp_id);

CREATE INDEX ix_mcp_access_requests_requested_at ON mcp_access_requests (requested_at);

CREATE INDEX ix_mcp_access_requests_status ON mcp_access_requests (status);

CREATE INDEX ix_mcp_access_requests_user_id ON mcp_access_requests (user_id);

CREATE TABLE mcp_user_permissions (
	id INTEGER NOT NULL AUTO_INCREMENT,
	user_id INTEGER NOT NULL,
	mcp_id INTEGER NOT NULL,
	granted_by INTEGER,
	granted_at DATETIME,
	expires_at DATETIME,
	PRIMARY KEY (id),
	CONSTRAINT unique_user_mcp_permission UNIQUE (user_id, mcp_id),
	FOREIGN KEY(user_id) REFERENCES users (id),
	FOREIGN KEY(mcp_id) REFERENCES mcp_catalog (id),
	FOREIGN KEY(granted_by) REFERENCES users (id)
)CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE INDEX ix_mcp_user_permissions_id ON mcp_user_permissions (id);

CREATE INDEX ix_mcp_user_permissions_mcp_id ON mcp_user_permissions (mcp_id);

CREATE INDEX ix_mcp_user_permissions_user_id ON mcp_user_permissions (user_id);
