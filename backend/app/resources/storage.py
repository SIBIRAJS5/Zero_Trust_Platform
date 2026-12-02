"""Private non-web-exposed file storage helper for protected research documents."""

import hashlib
import re
import uuid
from pathlib import Path

from fastapi import status

from app.api.errors import AppException
from app.config import get_settings

_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,158}$")
_STORAGE_KEY_RE = re.compile(r"^[0-9a-f]{32}\.bin$")


def sanitize_uploaded_filename(raw_filename: str | None) -> str:
    """Validate and normalize an uploaded filename, blocking path traversal."""
    if not raw_filename or not raw_filename.strip():
        raise AppException(
            "Uploaded document filename is required.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="INVALID_UPLOAD_FILENAME",
        )
    candidate = raw_filename.strip()
    if (
        "/" in candidate
        or "\\" in candidate
        or "\x00" in candidate
        or ".." in candidate
        or not _SAFE_FILENAME_RE.match(candidate)
    ):
        raise AppException(
            "Uploaded document filename contains disallowed characters or path segments.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="INVALID_UPLOAD_FILENAME",
        )
    return candidate


def _resolve_private_path(storage_object_key: str) -> Path:
    if not _STORAGE_KEY_RE.match(storage_object_key):
        raise AppException(
            "Requested document content could not be resolved.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="DOCUMENT_CONTENT_NOT_FOUND",
        )
    base_dir = get_settings().get_private_storage_dir()
    base_dir.mkdir(parents=True, exist_ok=True)
    target = (base_dir / storage_object_key).resolve()
    if target.parent != base_dir or not target.is_relative_to(base_dir):
        raise AppException(
            "Requested document content could not be resolved.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="DOCUMENT_CONTENT_NOT_FOUND",
        )
    return target


def write_private_document_bytes(data: bytes) -> tuple[str, str]:
    """Persist uploaded document bytes inside private storage and return (key, sha256)."""
    settings = get_settings()
    if not data:
        raise AppException(
            "Uploaded document file must not be empty.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="EMPTY_DOCUMENT_UPLOAD",
        )
    if len(data) > settings.max_document_upload_bytes:
        raise AppException(
            "Uploaded document exceeds the maximum permitted size.",
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            error_code="DOCUMENT_TOO_LARGE",
        )

    storage_object_key = f"{uuid.uuid4().hex}.bin"
    target = _resolve_private_path(storage_object_key)
    target.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    return storage_object_key, digest


def read_private_document_bytes(storage_object_key: str) -> bytes:
    """Read raw document bytes from private storage using an opaque object key."""
    target = _resolve_private_path(storage_object_key)
    if not target.is_file():
        raise AppException(
            "Requested document content is unavailable.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="DOCUMENT_CONTENT_NOT_FOUND",
        )
    return target.read_bytes()


def delete_private_document_bytes(storage_object_key: str) -> None:
    """Remove an uploaded document blob from private storage if present."""
    target = _resolve_private_path(storage_object_key)
    if target.is_file():
        target.unlink()

