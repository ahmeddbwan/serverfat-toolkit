"""Models and state structures for secure AWS S3 evidence delivery."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from app.util import redact_obj

ALLOWED_EVIDENCE_OBJECTS: tuple[str, ...] = (
    "evidence.zip",
    "results.json",
    "inventory.json",
    "summary.csv",
    "report.html",
    "SHA256SUMS",
    "upload-manifest.json",
)

EVIDENCE_CONTENT_TYPES: dict[str, str] = {
    "evidence.zip": "application/zip",
    "results.json": "application/json",
    "inventory.json": "application/json",
    "summary.csv": "text/csv; charset=utf-8",
    "report.html": "text/html; charset=utf-8",
    "SHA256SUMS": "text/plain; charset=utf-8",
    "upload-manifest.json": "application/json",
}


class UploadStatus(str, Enum):
    LOCAL_ONLY = "local_only"
    PENDING_UPLOAD = "pending_upload"
    UPLOADING = "uploading"
    UPLOADED_UNVERIFIED = "uploaded_unverified"
    UPLOADED_VERIFIED = "uploaded_verified"
    UPLOAD_FAILED = "upload_failed"
    AUTH_EXPIRED = "auth_expired"
    AUTH_REQUIRED = "auth_required"


UPLOAD_STATUS_LABELS: dict[str, str] = {
    UploadStatus.LOCAL_ONLY.value: "Local Only",
    UploadStatus.PENDING_UPLOAD.value: "Pending Upload",
    UploadStatus.UPLOADING.value: "Uploading",
    UploadStatus.UPLOADED_UNVERIFIED.value: "Uploaded — Verification Pending",
    UploadStatus.UPLOADED_VERIFIED.value: "Uploaded — Verified",
    UploadStatus.UPLOAD_FAILED.value: "Upload Failed",
    UploadStatus.AUTH_EXPIRED.value: "Authorization Expired",
    UploadStatus.AUTH_REQUIRED.value: "Authorization Required",
}


class UploadConfigError(ValueError):
    """Raised when upload authorization or S3 delivery configuration is invalid."""


class UploadAuthExpiredError(PermissionError):
    """Raised when upload authorization URLs or config have expired."""


class UploadBlockedError(RuntimeError):
    """Raised when upload cannot proceed safely (e.g. active workload running)."""


class UploadIntegrityError(RuntimeError):
    """Raised when local evidence verification or remote checksum check fails."""


@dataclass
class ObjectUploadState:
    name: str
    key: str
    size_bytes: int = 0
    sha256_hex: str = ""
    sha256_base64: str = ""
    status: str = UploadStatus.PENDING_UPLOAD.value
    attempts: int = 0
    http_status: int | None = None
    etag: str | None = None
    version_id: str | None = None
    remote_checksum_sha256: str | None = None
    remote_verification_status: str = "not_started"
    uploaded_at: str | None = None
    last_error: str | None = None
    error_category: str | None = None
    multipart: bool = False
    upload_id: str | None = None
    part_size_bytes: int | None = None
    part_count: int = 1
    completed_parts: dict[str, dict[str, Any]] = field(default_factory=dict)
    composite_checksum_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return redact_obj(asdict(self))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ObjectUploadState":
        known = set(cls.__dataclass_fields__.keys())
        return cls(**{k: v for k, v in (data or {}).items() if k in known})


@dataclass
class UploadState:
    schema_version: str = "1.0"
    project_id: str = ""
    service_tag: str = ""
    run_id: str = ""
    bucket: str = ""
    region: str = ""
    key_prefix: str = ""
    destination: str = "local_and_s3"
    status: str = UploadStatus.LOCAL_ONLY.value
    status_label: str = UPLOAD_STATUS_LABELS[UploadStatus.LOCAL_ONLY.value]
    auth_expires_at: str | None = None
    created_at: str = ""
    updated_at: str = ""
    started_at: str | None = None
    completed_at: str | None = None
    attempt_count: int = 0
    total_bytes: int = 0
    transferred_bytes: int = 0
    remote_verification_status: str = "not_started"
    remote_verification_note: str = ""
    last_error: str = ""
    error_category: str = ""
    retryable: bool = False
    interrupted: bool = False
    installation_id: str = ""
    session_id: str = ""
    delivery_mode: str = "enrolled"
    server_receipt: dict[str, Any] = field(default_factory=dict)
    objects: dict[str, ObjectUploadState] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["objects"] = {k: v.to_dict() for k, v in self.objects.items()}
        d["status_label"] = UPLOAD_STATUS_LABELS.get(self.status, self.status)
        return redact_obj(d)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "UploadState":
        raw = dict(data or {})
        raw_objs = raw.pop("objects", {}) or {}
        known = set(cls.__dataclass_fields__.keys())
        obj = cls(**{k: v for k, v in raw.items() if k in known})
        obj.objects = {k: ObjectUploadState.from_dict(v) for k, v in raw_objs.items() if isinstance(v, dict)}
        return obj


@dataclass
class UploadReceipt:
    schema_version: str = "1.0"
    generated_at: str = ""
    project_id: str = ""
    service_tag: str = ""
    run_id: str = ""
    bucket: str = ""
    region: str = ""
    key_prefix: str = ""
    destination: str = "local_and_s3"
    delivery_status: str = UploadStatus.LOCAL_ONLY.value
    delivery_status_label: str = UPLOAD_STATUS_LABELS[UploadStatus.LOCAL_ONLY.value]
    remote_verification_status: str = "not_started"
    remote_verification_note: str = ""
    attempt_count: int = 0
    started_at: str | None = None
    completed_at: str | None = None
    total_bytes: int = 0
    transferred_bytes: int = 0
    last_error: str = ""
    local_evidence_preserved: bool = True
    inspection_status_independent: bool = True
    installation_id: str = ""
    session_id: str = ""
    delivery_mode: str = "enrolled"
    server_receipt: dict[str, Any] = field(default_factory=dict)
    objects: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return redact_obj(asdict(self))

