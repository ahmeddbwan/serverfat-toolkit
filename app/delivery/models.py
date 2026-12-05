"""Models and state structures for secure AWS S3 evidence delivery."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from app.util import redact, redact_obj, sanitize_url_for_display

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
class AuthorizedObject:
    name: str
    key: str
    put_url: str
    head_url: str | None = None
    content_type: str | None = None
    expires_at: str | None = None
    expected_sha256_base64: str | None = None
    required_headers: dict[str, str] = field(default_factory=dict)

    def safe_summary(self) -> dict[str, Any]:
        """Return sanitized metadata safe for UI, logs, and reports (zero URL tokens)."""
        return {
            "name": self.name,
            "key": self.key,
            "put_url_redacted": sanitize_url_for_display(self.put_url),
            "has_head_url": bool(self.head_url),
            "content_type": self.content_type or EVIDENCE_CONTENT_TYPES.get(self.name),
            "expires_at": self.expires_at,
            "checksum_pinned": bool(self.expected_sha256_base64),
            "required_header_names": sorted(self.required_headers.keys()),
        }


@dataclass
class UploadAuthConfig:
    schema_version: str
    auth_type: str
    generated_at: str
    expires_at: str
    region: str
    bucket: str
    project_id: str
    service_tag: str
    run_id: str
    key_prefix: str
    checksum_mode: str = "sha256"
    sse_algorithm: str | None = "AES256"
    kms_key_id: str | None = None
    notes: str | None = None
    objects: dict[str, AuthorizedObject] = field(default_factory=dict)
    source_path: str = ""

    def safe_summary(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "auth_type": self.auth_type,
            "generated_at": self.generated_at,
            "expires_at": self.expires_at,
            "region": self.region,
            "bucket": self.bucket,
            "project_id": self.project_id,
            "service_tag": self.service_tag,
            "run_id": self.run_id,
            "key_prefix": self.key_prefix,
            "checksum_mode": self.checksum_mode,
            "sse_algorithm": self.sse_algorithm,
            "object_names": list(self.objects.keys()),
            "objects": {k: v.safe_summary() for k, v in self.objects.items()},
        }


@dataclass
class UploadValidationResult:
    valid: bool
    expired: bool = False
    auth_missing: bool = False
    permission_error: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    config: UploadAuthConfig | None = None
    effective_expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return redact_obj({
            "valid": self.valid,
            "expired": self.expired,
            "auth_missing": self.auth_missing,
            "permission_error": self.permission_error,
            "errors": [redact(e) for e in self.errors],
            "warnings": [redact(w) for w in self.warnings],
            "effective_expires_at": self.effective_expires_at,
            "config": self.config.safe_summary() if self.config else None,
        })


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
    auth_path: str = ""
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
    objects: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return redact_obj(asdict(self))

