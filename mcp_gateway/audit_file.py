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
The audit log as files of JSON lines, one file a day, in AUDIT_LOG_DIR.

Off unless AUDIT_LOG_DIR is set. A line holds what the audit_logs row does, and
is written even when the database can't take the row.

Each gateway writes files of its own, named after its host, so that replicas can
share a directory. A file is never renamed while it is written to.
"""

import gzip
import json
import logging
import os
import re
import shutil
import socket
import uuid
from datetime import date, datetime, timedelta
from pathlib import Path

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

from .config import settings
from .models import AuditLog

logger = logging.getLogger(__name__)

# Admin changes that a session has yet to commit.
_PENDING = "mcp_gateway_audit_file"
_FILE_NAME = re.compile(r"mcp_audit_(\d{4}-\d{2}-\d{2})_.+\.jsonl(\.gz)?")


def check_directory() -> None:
    """Create AUDIT_LOG_DIR if it is set, and raise if it can't be written to."""
    if not settings.AUDIT_LOG_DIR:
        return
    directory = Path(settings.AUDIT_LOG_DIR)
    try:
        directory.mkdir(mode=0o750, parents=True, exist_ok=True)
    except OSError as error:
        raise RuntimeError(
            f"AUDIT_LOG_DIR {directory} can't be created: {error}"
        ) from error
    if not os.access(directory, os.W_OK | os.X_OK):
        raise RuntimeError(f"AUDIT_LOG_DIR {directory} is not writable")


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


def _append(path: Path, line: bytes) -> None:
    """Add ``line`` to ``path`` whole, or raise and leave the file as it was."""
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        size = os.fstat(descriptor).st_size
        if os.write(descriptor, line) != len(line):
            # The next line would otherwise join the part that was written.
            os.ftruncate(descriptor, size)
            raise OSError(f"No space left for {path}")
    finally:
        os.close(descriptor)


def write(audit_log: AuditLog) -> None:
    """Write ``audit_log``, whose ``created_at`` is set, if AUDIT_LOG_DIR is set.

    Never raises: a call must not fail because its record can't be written.
    """
    if not settings.AUDIT_LOG_DIR:
        return
    try:
        name = f"mcp_audit_{audit_log.created_at:%Y-%m-%d}_{socket.gethostname()}.jsonl"
        _append(Path(settings.AUDIT_LOG_DIR) / name, (_line(audit_log) + "\n").encode())
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("Failed to write an audit record to AUDIT_LOG_DIR")


def write_on_commit(db: Session, audit_log: AuditLog) -> None:
    """Write ``audit_log`` once ``db`` commits, and not at all if it rolls back."""
    db.info.setdefault(_PENDING, []).append(audit_log)


@event.listens_for(Session, "after_commit")
def _write_pending(db: Session) -> None:
    for audit_log in db.info.pop(_PENDING, []):
        write(audit_log)


@event.listens_for(Session, "after_rollback")
def _drop_pending(db: Session) -> None:
    db.info.pop(_PENDING, None)


def _compress(path: Path) -> None:
    """Replace ``path`` with ``path``.gz, which appears only once it is whole."""
    partial = path.with_name(f".{path.name}.{uuid.uuid4()}")
    try:
        with open(path, "rb") as source, gzip.open(partial, "wb") as target:
            shutil.copyfileobj(source, target)
        partial.chmod(0o640)
        os.replace(partial, path.with_name(path.name + ".gz"))
        path.unlink(missing_ok=True)
    finally:
        partial.unlink(missing_ok=True)


def tidy() -> None:
    """Compress files of past days, and delete those older than AUDIT_LOG_FILE_DAYS.

    Yesterday's file stays as it is, so that a collector can finish reading it.
    """
    if not settings.AUDIT_LOG_DIR:
        return
    today = datetime.utcnow().date()
    try:
        for path in sorted(Path(settings.AUDIT_LOG_DIR).iterdir()):
            name = _FILE_NAME.fullmatch(path.name)
            if not name:
                continue
            age = today - date.fromisoformat(name[1])
            if settings.AUDIT_LOG_FILE_DAYS and age.days > settings.AUDIT_LOG_FILE_DAYS:
                path.unlink(missing_ok=True)
            elif age > timedelta(days=1) and not name[2]:
                try:
                    _compress(path)
                except FileNotFoundError:
                    pass  # Another replica has just compressed it.
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("Failed to tidy AUDIT_LOG_DIR")
