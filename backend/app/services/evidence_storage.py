"""Private S3-compatible object storage for evidence bytes."""

from __future__ import annotations

from typing import BinaryIO, Protocol
from urllib.parse import quote

import boto3

from ..core.config import (
    EVIDENCE_S3_ACCESS_KEY,
    EVIDENCE_S3_BUCKET,
    EVIDENCE_S3_ENDPOINT_URL,
    EVIDENCE_S3_REGION,
    EVIDENCE_S3_SECRET_KEY,
    EVIDENCE_SIGNED_URL_TTL,
)


class EvidenceStorage(Protocol):
    bucket: str

    def put_file(
        self,
        key: str,
        file_obj: BinaryIO,
        *,
        size: int,
        sha256: str,
        content_type: str,
        filename: str,
    ) -> None: ...

    def create_download_url(self, key: str) -> str: ...

    def delete_file(self, key: str) -> None: ...


class S3EvidenceStorage:
    """S3-compatible adapter. Callers must authorize before accessing objects."""

    def __init__(
        self,
        *,
        endpoint_url: str = EVIDENCE_S3_ENDPOINT_URL,
        region: str = EVIDENCE_S3_REGION,
        bucket: str = EVIDENCE_S3_BUCKET,
        access_key: str = EVIDENCE_S3_ACCESS_KEY,
        secret_key: str = EVIDENCE_S3_SECRET_KEY,
        signed_url_ttl: int = EVIDENCE_SIGNED_URL_TTL,
        client=None,
    ) -> None:
        self.bucket = bucket
        self.signed_url_ttl = signed_url_ttl
        self.client = client or boto3.client(
            "s3",
            endpoint_url=endpoint_url or None,
            region_name=region,
            aws_access_key_id=access_key or None,
            aws_secret_access_key=secret_key or None,
        )

    def put_file(
        self,
        key: str,
        file_obj: BinaryIO,
        *,
        size: int,
        sha256: str,
        content_type: str,
        filename: str,
    ) -> None:
        disposition = f"attachment; filename*=UTF-8''{quote(filename, safe='')}"
        self.client.upload_fileobj(
            file_obj,
            self.bucket,
            key,
            ExtraArgs={
                "ContentType": content_type,
                "ContentDisposition": disposition,
                "CacheControl": "private, no-store, max-age=0",
                "Metadata": {"sha256": sha256, "size-bytes": str(size)},
            },
        )

    def create_download_url(self, key: str) -> str:
        return self.client.generate_presigned_url(
            "get_object",
            Params={"Bucket": self.bucket, "Key": key},
            ExpiresIn=self.signed_url_ttl,
        )

    def delete_file(self, key: str) -> None:
        self.client.delete_object(Bucket=self.bucket, Key=key)


_storage: S3EvidenceStorage | None = None


def get_evidence_storage() -> S3EvidenceStorage:
    global _storage
    if _storage is None:
        _storage = S3EvidenceStorage()
    return _storage
