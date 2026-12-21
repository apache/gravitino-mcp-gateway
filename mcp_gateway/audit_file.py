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

Each gateway process writes files of its own, named after its host, its process ID
and a random ID, so that replicas can share a directory. A file is never renamed
while it is written to.
"""

import gzip
import json
import logging
import os
import re
import shutil
import socket
import stat
import threading
import time
import uuid
from datetime import date, datetime, timedelta
from pathlib import Path

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

from .config import settings
from .json_safe import json_safe
from .models import AuditLog

logger = logging.getLogger(__name__)

# Admin changes that a session has yet to commit.
_PENDING = "mcp_gateway_audit_file"
# Requests write from several threads, and a file has one writer at a time.
_WRITE_LOCK = threading.Lock()
# Containers can have the same host name and process ID, so those don't tell
# replicas apart. The process ID does tell forked workers apart.
_INSTANCE_ID = uuid.uuid4().hex[:12]
_FILE_NAME = re.compile(r"mcp_audit_(\d{4}-\d{2}-\d{2})_.+\.jsonl(\.gz)?")
# Files that are deleted once they have served, unless the gateway is killed first.
_TEMPORARY_PREFIX = ".mcp_audit_"


def check_directory() -> None:
    """Create AUDIT_LOG_DIR if it is set, and raise if it can't be written to."""
    if not settings.AUDIT_LOG_DIR:
        return
    directory = Path(settings.AUDIT_LOG_DIR)
    probe = directory / f"{_TEMPORARY_PREFIX}probe.{uuid.uuid4()}"
    try:
        directory.mkdir(mode=0o750, parents=True, exist_ok=True)
        # Permission isn't enough: the volume can be full or over quota, which
        # some file systems report only once the data is flushed.
        try:
            with open(probe, "xb") as file:
                file.write(bytes(4096))
                file.flush()
                os.fsync(file.fileno())
        finally:
            probe.unlink(missing_ok=True)
    except OSError as error:
        raise RuntimeError(
            f"AUDIT_LOG_DIR {directory} can't be written to: {error}"
        ) from error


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
    return json.dumps(
        {"event": "mcp_audit", "event_id": str(uuid.uuid4()), **json_safe(fields)},
        allow_nan=False,
    )


def _append(path: Path, line: bytes) -> None:
    """Add ``line`` to ``path`` whole, or raise and leave the file as it was."""
    with _WRITE_LOCK:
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
        writer = f"{socket.gethostname()}_{os.getpid()}_{_INSTANCE_ID}"
        name = f"mcp_audit_{audit_log.created_at:%Y-%m-%d}_{writer}.jsonl"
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
        with open(path, "rb") as source:
            # Never readable by more users than the original.
            mode = stat.S_IMODE(os.fstat(source.fileno()).st_mode)
            descriptor = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            with os.fdopen(descriptor, "wb") as target:
                with gzip.GzipFile(path.name, "wb", fileobj=target) as compressed:
                    shutil.copyfileobj(source, compressed)
        os.replace(partial, path.with_name(path.name + ".gz"))
        path.unlink(missing_ok=True)
    finally:
        partial.unlink(missing_ok=True)


def _tidy_file(path: Path, today: date) -> None:
    """Compress or delete ``path``, if it is the gateway's and old enough."""
    if path.name.startswith(_TEMPORARY_PREFIX):
        # Another replica may be writing to a newer one.
        if time.time() - path.stat().st_mtime > timedelta(days=1).total_seconds():
            path.unlink(missing_ok=True)
        return
    name = _FILE_NAME.fullmatch(path.name)
    if not name:
        return
    age = today - date.fromisoformat(name[1])
    if settings.AUDIT_LOG_FILE_DAYS and age.days > settings.AUDIT_LOG_FILE_DAYS:
        path.unlink(missing_ok=True)
    elif age > timedelta(days=1) and not name[2]:
        try:
            _compress(path)
        except FileNotFoundError:
            pass  # Another replica has just compressed it.


def tidy() -> None:
    """Compress files of past days, and delete those older than AUDIT_LOG_FILE_DAYS.

    Yesterday's file stays as it is, so that a collector can finish reading it.
    """
    if not settings.AUDIT_LOG_DIR:
        return
    today = datetime.utcnow().date()
    try:
        paths = sorted(Path(settings.AUDIT_LOG_DIR).iterdir())
    except OSError:
        logger.exception("Failed to list AUDIT_LOG_DIR")
        return
    for path in paths:
        # One bad file must not keep the others for ever.
        try:
            _tidy_file(path, today)
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception("Failed to tidy %s in AUDIT_LOG_DIR", path.name)
