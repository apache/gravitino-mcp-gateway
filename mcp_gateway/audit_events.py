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

"""
Audit events as JSON lines on standard output, for a log collector or a SIEM.

Off unless AUDIT_LOG_STDOUT is set. An event holds what the audit_logs row does,
and is written even when the database can't take the row.
"""

import json
import logging
import sys
import uuid

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

from .config import settings
from .models import AuditLog

# Admin changes that a session has yet to commit.
_PENDING = "mcp_gateway_audit_events"

# The gateway's other logs go to standard error, through the root logger. Audit
# events are redacted already, and log redaction could break their JSON.
_logger = logging.getLogger("mcp_gateway.audit_events")
_logger.setLevel(logging.INFO)
_logger.propagate = False


class _StdoutHandler(logging.StreamHandler):
    """Writes to the current sys.stdout, which can be replaced after import."""

    def emit(self, record: logging.LogRecord) -> None:
        self.stream = sys.stdout
        super().emit(record)


_logger.addHandler(_StdoutHandler(sys.stdout))


def _line(audit_log: AuditLog) -> str:
    """``audit_log`` as one line of JSON."""
    fields = {
        column.key: getattr(audit_log, column.key)
        for column in inspect(AuditLog).column_attrs
        # The row may not exist, so the event has an ID of its own instead.
        if column.key != "id"
    }
    # Stored times are UTC without saying so.
    fields["created_at"] = fields["created_at"].isoformat() + "Z"
    return json.dumps({"event": "mcp_audit", "event_id": str(uuid.uuid4()), **fields})


def emit(audit_log: AuditLog) -> None:
    """Write ``audit_log``, whose ``created_at`` is set, if AUDIT_LOG_STDOUT is on.

    Never raises: a call must not fail because its event can't be written.
    """
    if not settings.AUDIT_LOG_STDOUT:
        return
    try:
        _logger.info("%s", _line(audit_log))
    except Exception:  # pylint: disable=broad-exception-caught
        logging.getLogger("mcp_gateway.audit").warning(
            "Failed to write an audit event", exc_info=True
        )


def emit_on_commit(db: Session, audit_log: AuditLog) -> None:
    """Write ``audit_log`` once ``db`` commits, and not at all if it rolls back."""
    db.info.setdefault(_PENDING, []).append(audit_log)


@event.listens_for(Session, "after_commit")
def _emit_pending(db: Session) -> None:
    for audit_log in db.info.pop(_PENDING, []):
        emit(audit_log)


@event.listens_for(Session, "after_rollback")
def _drop_pending(db: Session) -> None:
    db.info.pop(_PENDING, None)
