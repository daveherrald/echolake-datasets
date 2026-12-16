#!/usr/bin/env python3
"""Publish external EchoLake payload families without persistent local copies.

The BOTS source is the private requester-pays S3 collection. The Splunk source
is the commit-pinned attack_data repository. Release metadata is built from the
committed checksum catalogs, then payloads are streamed into a private Hugging
Face dataset repository in resumable batches. This tool never deletes sources,
staging data, Hub files, or S3 objects.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import ssl
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from threading import Lock
from typing import Any, BinaryIO
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

import yaml


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PUBLISHING_ROOT = REPOSITORY_ROOT / "publishing" / "huggingface"
BOTS_ROOT = REPOSITORY_ROOT / "datasets" / "bots"
BOTS_AUDIT_PATH = REPOSITORY_ROOT / "scripts" / "data" / "bots_sha256.json"
SPLUNK_CATALOG_PATH = REPOSITORY_ROOT / "scripts" / "data" / "splunk_catalog.json"
SOURCE_REVISION = "pre-huggingface-cutover-2026-12-16"
USER_AGENT = "echolake-huggingface-release/1.0"
CHUNK_SIZE = 1 << 20


@dataclass(frozen=True)
class ExternalReleaseConfig:
    slug: str
    repo_id: str
    title: str
    description: str
    license_id: str
    release_tag: str


CONFIGS = {
    config.slug: config
    for config in (
        ExternalReleaseConfig(
            slug="bots",
            repo_id="daveherrald/echolake-bots",
            title="EchoLake Boss of the SOC Telemetry",
            description=(
                "Native multi-source security telemetry from Splunk Boss of the SOC, "
                "including original and documented time-shifted EchoLake releases."
            ),
            license_id="cc0-1.0",
            release_tag="bots-family-v1.0.0",
        ),
        ExternalReleaseConfig(
            slug="splunk-detections",
            repo_id="daveherrald/echolake-splunk-detections",
            title="EchoLake Splunk Security Content Attack Data",
            description=(
                "Integrity-pinned sample attack data used by the EchoLake catalog of "
                "Splunk Security Content detection datasets."
            ),
            license_id="apache-2.0",
            release_tag="splunk-detections-v1.0.0",
        ),
    )
}


def load_yaml(path: Path) -> dict[str, Any]:
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected a YAML mapping: {path}")
    return value


def write_if_changed(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return
    path.write_text(content, encoding="utf-8")


def locked_release(slug: str) -> dict[str, str] | None:
    """Return a published release lock entry when one exists."""

    path = PUBLISHING_ROOT / "releases.lock.json"
    if not path.exists():
        return None
    lock = json.loads(path.read_text(encoding="utf-8"))
    release = (lock.get("releases") or {}).get(slug)
    if release is None:
        return None
    if not isinstance(release, dict):
        raise ValueError(f"locked {slug} release is not a mapping")
    for field in ("repo_id", "commit"):
        if not isinstance(release.get(field), str) or not release[field]:
            raise ValueError(f"locked {slug} release lacks {field}")
    return release


def bots_records() -> tuple[list[dict[str, Any]], int, int]:
    audit = json.loads(BOTS_AUDIT_PATH.read_text(encoding="utf-8"))
    objects = audit.get("objects")
    if not isinstance(objects, dict):
        raise ValueError("BOTS checksum audit lacks objects")
    release = locked_release("bots")
    records: list[dict[str, Any]] = []
    manifest_count = 0
    for manifest_path in sorted(BOTS_ROOT.glob("*/dataset.yaml")):
        manifest_count += 1
        manifest = load_yaml(manifest_path)
        metadata = manifest.get("metadata") or {}
        dataset = str(metadata.get("name") or manifest_path.parent.name)
        version = str(metadata.get("version") or "1.0.0")
        references = (manifest.get("files") or {}).get("references") or []
        for index, reference in enumerate(references):
            uri = str(reference["uri"])
            parsed = urlsplit(uri)
            source_prefix = f"s3://echolake-datasets/native/{dataset}/"
            if uri.startswith(source_prefix):
                source_uri = uri
                relative = uri[len(source_prefix) :]
            elif release is not None:
                hub_prefix = (
                    f"https://huggingface.co/datasets/{release['repo_id']}/resolve/"
                    f"{release['commit']}/releases/{dataset}/{version}/"
                )
                if not uri.startswith(hub_prefix):
                    raise ValueError(f"unsupported BOTS release source: {uri}")
                relative = uri[len(hub_prefix) :]
                source_uri = source_prefix + relative
            else:
                raise ValueError(f"unsupported BOTS source: {uri}")
            if parsed.query or parsed.fragment or not relative:
                raise ValueError(f"unsupported BOTS source: {uri}")
            record = objects.get(source_uri)
            if not isinstance(record, dict):
                raise ValueError(f"BOTS audit record missing: {source_uri}")
            digest = str(record.get("sha256") or "")
            if reference.get("checksum") != f"sha256:{digest}":
                raise ValueError(
                    f"BOTS manifest and audit checksum differ: {source_uri}"
                )
            size = record.get("size")
            if not isinstance(size, int) or size < 0:
                raise ValueError(f"BOTS audit size is invalid: {source_uri}")
            records.append(
                {
                    "dataset": dataset,
                    "dataset_version": version,
                    "manifest": manifest_path.relative_to(REPOSITORY_ROOT).as_posix(),
                    "reference_index": index,
                    "source_uri": source_uri,
                    "path_in_repo": (
                        Path("releases") / dataset / version / relative
                    ).as_posix(),
                    "sha256": digest,
                    "bytes": size,
                }
            )
    paths = [record["path_in_repo"] for record in records]
    if len(paths) != len(set(paths)):
        raise ValueError("BOTS release contains duplicate destination paths")
    return records, manifest_count, len(records)


def splunk_source_urls(revision: str, path: str) -> tuple[str, str]:
    encoded = quote(path, safe="/")
    media = (
        "https://media.githubusercontent.com/media/splunk/attack_data/"
        f"{revision}/{encoded}"
    )
    raw = f"https://raw.githubusercontent.com/splunk/attack_data/{revision}/{encoded}"
    return media, raw


def tls_context() -> ssl.SSLContext:
    try:
        import certifi
    except ImportError as error:
        raise ValueError("certifi is required for external release HTTP access") from error
    return ssl.create_default_context(cafile=certifi.where())


def http_size(url: str, fallback_url: str, context: ssl.SSLContext) -> tuple[str, int]:
    for candidate in (url, fallback_url):
        request = Request(candidate, method="HEAD", headers={"User-Agent": USER_AGENT})
        try:
            with urlopen(request, timeout=120, context=context) as response:
                length = response.headers.get("Content-Length")
                if length is None or not length.isdigit():
                    raise ValueError(f"source lacks Content-Length: {candidate}")
                return candidate, int(length)
        except HTTPError as error:
            if error.code == 404 and candidate == url:
                continue
            raise
    raise ValueError(f"source is unavailable: {url}")


def splunk_records(workers: int) -> tuple[list[dict[str, Any]], int, int]:
    catalog = json.loads(SPLUNK_CATALOG_PATH.read_text(encoding="utf-8"))
    revision = str(catalog["attack_data_revision"])
    unique: dict[str, dict[str, Any]] = {}
    reference_count = 0
    for dataset in catalog["datasets"]:
        for reference in dataset["references"]:
            reference_count += 1
            path = str(reference["path"])
            digest = str(reference["sha256"])
            existing = unique.get(path)
            if existing is not None and existing["sha256"] != digest:
                raise ValueError(f"Splunk catalog has conflicting checksums for {path}")
            if existing is None:
                media, raw = splunk_source_urls(revision, path)
                unique[path] = {
                    "upstream_path": path,
                    "source_uri": media,
                    "fallback_uri": raw,
                    "path_in_repo": (
                        Path("releases") / "attack-data" / revision / path
                    ).as_posix(),
                    "sha256": digest,
                }

    context = tls_context()
    lock = Lock()
    complete = 0

    def inspect(record: dict[str, Any]) -> None:
        nonlocal complete
        selected, size = http_size(
            record["source_uri"], record["fallback_uri"], context
        )
        record["source_uri"] = selected
        record["bytes"] = size
        with lock:
            complete += 1
            if complete % 200 == 0:
                print(f"Inspected {complete:,}/{len(unique):,} Splunk objects", flush=True)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(inspect, record) for record in unique.values()]
        for future in as_completed(futures):
            future.result()
    records = sorted(unique.values(), key=lambda item: item["path_in_repo"])
    return records, int(catalog["dataset_count"]), reference_count


def card(
    config: ExternalReleaseConfig,
    dataset_count: int,
    reference_count: int,
    records: list[dict[str, Any]],
) -> str:
    total_bytes = sum(record["bytes"] for record in records)
    if config.slug == "bots":
        source_text = """## Source and attribution

Boss of the SOC datasets were created and published by Splunk under CC0-1.0.
The original projects are [botsv1](https://github.com/splunk/botsv1),
[botsv2](https://github.com/splunk/botsv2), and
[botsv3](https://github.com/splunk/botsv3). EchoLake adds replay manifests,
integrity metadata, and documented time-shifted variants.
"""
    else:
        revision = json.loads(
            SPLUNK_CATALOG_PATH.read_text(encoding="utf-8")
        )["attack_data_revision"]
        source_text = f"""## Source and attribution

Payloads come from [Splunk attack_data](https://github.com/splunk/attack_data)
at commit `{revision}` and retain the upstream Apache-2.0 license. EchoLake adds
an integrity-pinned catalog and replay metadata. Detection rule provenance stays
in the GitHub catalog.
"""
    return f"""---
license: {config.license_id}
pretty_name: {config.title}
tags:
- cybersecurity
- security-telemetry
- echolake
---

# {config.title}

{config.description}

{source_text}

This repository is the immutable payload distribution layer for the
[EchoLake dataset catalog](https://github.com/daveherrald/echolake-datasets).
The GitHub catalog carries manifests, provenance, documentation, and integrity
metadata. Files remain in their native formats so byte identity and parser
behavior are preserved.

## Release contents

- Dataset manifests: {dataset_count:,}
- Manifest references: {reference_count:,}
- Unique payload files: {len(records):,}
- Payload bytes: {total_bytes:,}
- Integrity: `SHA256SUMS` and `release.json`
- License: {config.license_id}

EchoLake manifests use full 40-character Hub commit URLs and verify every file
against its authored SHA-256. Human-readable tags identify releases, but replay
does not depend on a mutable branch or tag. The public payload is also mirrored
in a separate commit-addressed Amazon S3 prefix.
"""


def build(config: ExternalReleaseConfig, workers: int) -> None:
    if config.slug == "bots":
        records, dataset_count, reference_count = bots_records()
    else:
        records, dataset_count, reference_count = splunk_records(workers)
    publishing = PUBLISHING_ROOT / config.slug
    release = {
        "schema_version": "1.0.0",
        "repo_id": config.repo_id,
        "release_tag": config.release_tag,
        "source_repository": "https://github.com/daveherrald/echolake-datasets",
        "source_revision": SOURCE_REVISION,
        "generated": date.today().isoformat(),
        "dataset_count": dataset_count,
        "reference_count": reference_count,
        "file_count": len(records),
        "total_bytes": sum(record["bytes"] for record in records),
        "files": records,
    }
    write_if_changed(publishing / "README.md", card(config, dataset_count, reference_count, records))
    write_if_changed(
        publishing / "release.json",
        json.dumps(release, indent=2, sort_keys=True) + "\n",
    )
    write_if_changed(
        publishing / "SHA256SUMS",
        "".join(
            f"{record['sha256']}  {record['path_in_repo']}\n" for record in records
        ),
    )
    print(
        f"Built {config.slug}: {dataset_count:,} dataset(s), "
        f"{reference_count:,} reference(s), {len(records):,} unique payload(s), "
        f"{release['total_bytes']:,} bytes"
    )


def load_release(config: ExternalReleaseConfig) -> dict[str, Any]:
    path = PUBLISHING_ROOT / config.slug / "release.json"
    if not path.is_file():
        raise ValueError(f"build release metadata first: {path}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if value.get("repo_id") != config.repo_id:
        raise ValueError(f"release metadata repository mismatch: {path}")
    return value


def open_source(
    config: ExternalReleaseConfig,
    record: dict[str, Any],
    s3: Any,
    http: Any,
) -> io.BufferedReader:
    if config.slug == "bots":
        parsed = urlsplit(record["source_uri"])
        raw = s3.open(f"{parsed.netloc}/{parsed.path.lstrip('/')}", "rb")
    else:
        raw = http.open(record["source_uri"], "rb", block_size=8 * CHUNK_SIZE)
    return io.BufferedReader(raw, buffer_size=CHUNK_SIZE)


def upload(config: ExternalReleaseConfig, batch_size: int, limit: int | None) -> None:
    try:
        import fsspec
        import s3fs
        from huggingface_hub import CommitOperationAdd, HfApi
    except ImportError as error:
        raise ValueError(
            "upload requires huggingface_hub, fsspec, s3fs, and hf_xet"
        ) from error

    release = load_release(config)
    api = HfApi()
    existing = set(api.list_repo_files(config.repo_id, repo_type="dataset"))
    publishing = PUBLISHING_ROOT / config.slug
    metadata_operations = [
        CommitOperationAdd(path_in_repo=name, path_or_fileobj=publishing / name)
        for name in ("README.md", "SHA256SUMS", "release.json")
        if name not in existing
    ]
    if metadata_operations:
        api.create_commit(
            repo_id=config.repo_id,
            repo_type="dataset",
            operations=metadata_operations,
            commit_message=f"Add {config.release_tag} release metadata",
        )
        existing.update(operation.path_in_repo for operation in metadata_operations)

    pending = [
        record
        for record in release["files"]
        if record["path_in_repo"] not in existing
    ]
    if limit is not None:
        pending = pending[:limit]
    if not pending:
        info = api.dataset_info(config.repo_id)
        print(f"No pending {config.slug} payloads; current commit {info.sha}")
        return

    s3 = s3fs.S3FileSystem(requester_pays=True)
    http = fsspec.filesystem("http", client_kwargs={"headers": {"User-Agent": USER_AGENT}})
    uploaded = 0
    for offset in range(0, len(pending), batch_size):
        batch = pending[offset : offset + batch_size]
        handles: list[BinaryIO] = []
        operations = []
        try:
            for record in batch:
                handle = open_source(config, record, s3, http)
                handles.append(handle)
                operation = CommitOperationAdd(
                    path_in_repo=record["path_in_repo"],
                    path_or_fileobj=handle,
                )
                actual = operation.upload_info.sha256.hex()
                if actual != record["sha256"]:
                    raise ValueError(
                        f"source checksum mismatch for {record['source_uri']}: "
                        f"expected {record['sha256']}, got {actual}"
                    )
                if operation.upload_info.size != record["bytes"]:
                    raise ValueError(
                        f"source size mismatch for {record['source_uri']}: "
                        f"expected {record['bytes']}, got {operation.upload_info.size}"
                    )
                operations.append(operation)
            api.create_commit(
                repo_id=config.repo_id,
                repo_type="dataset",
                operations=operations,
                commit_message=(
                    f"Upload {config.release_tag} payloads "
                    f"{offset + 1:,}-{offset + len(batch):,}"
                ),
            )
        finally:
            for handle in handles:
                handle.close()
        uploaded += len(batch)
        print(f"Uploaded {uploaded:,}/{len(pending):,} pending payloads", flush=True)
    info = api.dataset_info(config.repo_id)
    print(f"Upload complete for {config.slug}; current commit {info.sha}")


def upload_metadata(config: ExternalReleaseConfig) -> None:
    try:
        from huggingface_hub import CommitOperationAdd, HfApi
    except ImportError as error:
        raise ValueError("upload-metadata requires huggingface_hub") from error
    load_release(config)
    publishing = PUBLISHING_ROOT / config.slug
    operations = [
        CommitOperationAdd(path_in_repo=name, path_or_fileobj=publishing / name)
        for name in ("README.md", "SHA256SUMS", "release.json")
    ]
    api = HfApi()
    result = api.create_commit(
        repo_id=config.repo_id,
        repo_type="dataset",
        operations=operations,
        commit_message=f"Finalize {config.release_tag} release metadata",
    )
    print(f"Release metadata committed for {config.slug}: {result.oid}")


def verify_hub(config: ExternalReleaseConfig, commit: str, workers: int) -> None:
    try:
        from huggingface_hub import HfApi, get_token
    except ImportError as error:
        raise ValueError("verify-hub requires huggingface_hub") from error
    release = load_release(config)
    api = HfApi()
    info = api.dataset_info(config.repo_id, revision=commit)
    if info.sha != commit:
        raise ValueError(f"Hub revision mismatch: expected {commit}, got {info.sha}")
    token = get_token()
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    context = tls_context()
    publishing = PUBLISHING_ROOT / config.slug
    for name in ("README.md", "SHA256SUMS", "release.json"):
        source = publishing / name
        url = (
            f"https://huggingface.co/datasets/{config.repo_id}/resolve/{commit}/"
            f"{name}"
        )
        request = Request(url, headers=headers)
        digest = hashlib.sha256()
        size = 0
        with urlopen(request, timeout=120, context=context) as response:
            while chunk := response.read(CHUNK_SIZE):
                digest.update(chunk)
                size += len(chunk)
        if size != source.stat().st_size or digest.hexdigest() != local_sha256(source):
            raise ValueError(f"Hub release metadata mismatch: {name}")
    state = {"files": 0, "bytes": 0}
    lock = Lock()

    def verify(record: dict[str, Any]) -> None:
        import hashlib

        url = (
            f"https://huggingface.co/datasets/{config.repo_id}/resolve/{commit}/"
            f"{quote(record['path_in_repo'], safe='/')}"
        )
        request = Request(url, headers=headers)
        digest = hashlib.sha256()
        size = 0
        with urlopen(request, timeout=300, context=context) as response:
            while chunk := response.read(CHUNK_SIZE):
                digest.update(chunk)
                size += len(chunk)
        if size != record["bytes"] or digest.hexdigest() != record["sha256"]:
            raise ValueError(
                f"Hub payload mismatch {record['path_in_repo']}: "
                f"bytes={size}/{record['bytes']} "
                f"sha256={digest.hexdigest()}/{record['sha256']}"
            )
        with lock:
            state["files"] += 1
            state["bytes"] += size
            if state["files"] % 100 == 0:
                print(
                    f"Verified {state['files']:,}/{len(release['files']):,} Hub payloads",
                    flush=True,
                )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(verify, record) for record in release["files"]]
        for future in as_completed(futures):
            future.result()
    print(
        f"Verified {state['files']:,} {config.slug} Hub payloads, "
        f"{state['bytes']:,} bytes at {commit}"
    )


def local_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def s3_expectations(
    config: ExternalReleaseConfig,
    release: dict[str, Any],
) -> dict[str, tuple[int, str]]:
    expected = {
        record["path_in_repo"]: (record["bytes"], record["sha256"])
        for record in release["files"]
    }
    publishing = PUBLISHING_ROOT / config.slug
    for name in ("README.md", "SHA256SUMS", "release.json"):
        source = publishing / name
        expected[name] = (source.stat().st_size, local_sha256(source))
    return expected


def mirror_s3(config: ExternalReleaseConfig, commit: str, workers: int) -> None:
    try:
        import boto3
        from boto3.s3.transfer import TransferConfig
        from botocore.config import Config
        from huggingface_hub import get_token
    except ImportError as error:
        raise ValueError("mirror-s3 requires boto3 and huggingface_hub") from error

    release = load_release(config)
    expected = s3_expectations(config, release)
    bucket = "echolake-datasets"
    prefix = f"hf-mirror/echolake-{config.slug}/{commit}/"
    client = boto3.client(
        "s3",
        config=Config(
            max_pool_connections=max(workers * 2, 16),
            retries={"max_attempts": 10, "mode": "adaptive"},
        ),
    )
    existing: dict[str, int] = {}
    paginator = client.get_paginator("list_objects_v2")
    for page in paginator.paginate(
        Bucket=bucket,
        Prefix=prefix,
        RequestPayer="requester",
    ):
        for item in page.get("Contents", []):
            existing[item["Key"][len(prefix) :]] = item["Size"]

    publishing = PUBLISHING_ROOT / config.slug
    for name in ("README.md", "SHA256SUMS", "release.json"):
        size, _ = expected[name]
        if existing.get(name) == size:
            continue
        with (publishing / name).open("rb") as handle:
            client.upload_fileobj(
                handle,
                bucket,
                prefix + name,
                ExtraArgs={"ChecksumAlgorithm": "SHA256"},
            )

    token = get_token()
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    context = tls_context()
    transfer = TransferConfig(use_threads=False)
    state = {"files": 0, "bytes": 0}
    lock = Lock()

    def mirror(record: dict[str, Any]) -> None:
        destination = record["path_in_repo"]
        if existing.get(destination) == record["bytes"]:
            with lock:
                state["files"] += 1
                state["bytes"] += record["bytes"]
            return
        if config.slug == "bots":
            parsed = urlsplit(record["source_uri"])
            client.copy_object(
                Bucket=bucket,
                Key=prefix + destination,
                CopySource={
                    "Bucket": parsed.netloc,
                    "Key": parsed.path.lstrip("/"),
                },
                RequestPayer="requester",
                ChecksumAlgorithm="SHA256",
            )
        else:
            url = (
                f"https://huggingface.co/datasets/{config.repo_id}/resolve/{commit}/"
                f"{quote(destination, safe='/')}"
            )
            request = Request(url, headers=headers)
            with urlopen(request, timeout=300, context=context) as response:
                client.upload_fileobj(
                    response,
                    bucket,
                    prefix + destination,
                    ExtraArgs={"ChecksumAlgorithm": "SHA256"},
                    Config=transfer,
                )
        with lock:
            state["files"] += 1
            state["bytes"] += record["bytes"]
            if state["files"] % 100 == 0:
                print(
                    f"Mirrored {state['files']:,}/{len(release['files']):,} payloads",
                    flush=True,
                )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(mirror, record) for record in release["files"]]
        for future in as_completed(futures):
            future.result()
    print(
        f"S3 mirror complete for {config.slug}: {state['files']:,} payloads, "
        f"{state['bytes']:,} payload bytes at s3://{bucket}/{prefix}"
    )


def verify_s3(config: ExternalReleaseConfig, commit: str, workers: int) -> None:
    try:
        import boto3
        from botocore.config import Config
    except ImportError as error:
        raise ValueError("verify-s3 requires boto3") from error

    release = load_release(config)
    expected = s3_expectations(config, release)
    bucket = "echolake-datasets"
    prefix = f"hf-mirror/echolake-{config.slug}/{commit}/"
    client = boto3.client(
        "s3",
        config=Config(
            max_pool_connections=max(workers * 2, 16),
            retries={"max_attempts": 10, "mode": "adaptive"},
        ),
    )
    actual: dict[str, int] = {}
    paginator = client.get_paginator("list_objects_v2")
    for page in paginator.paginate(
        Bucket=bucket,
        Prefix=prefix,
        RequestPayer="requester",
    ):
        for item in page.get("Contents", []):
            actual[item["Key"][len(prefix) :]] = item["Size"]
    if set(actual) != set(expected):
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        raise ValueError(
            f"S3 mirror object set differs: missing={missing[:10]} extra={extra[:10]}"
        )
    for relative, (size, _) in expected.items():
        if actual[relative] != size:
            raise ValueError(
                f"S3 mirror size mismatch for {relative}: {actual[relative]} != {size}"
            )

    state = {"files": 0, "bytes": 0}
    lock = Lock()

    def verify(item: tuple[str, tuple[int, str]]) -> None:
        relative, (size, wanted) = item
        response = client.get_object(
            Bucket=bucket,
            Key=prefix + relative,
            RequestPayer="requester",
        )
        digest = hashlib.sha256()
        read = 0
        try:
            for chunk in iter(lambda: response["Body"].read(CHUNK_SIZE), b""):
                digest.update(chunk)
                read += len(chunk)
        finally:
            response["Body"].close()
        if read != size or digest.hexdigest() != wanted:
            raise ValueError(
                f"S3 mirror mismatch {relative}: bytes={read}/{size} "
                f"sha256={digest.hexdigest()}/{wanted}"
            )
        with lock:
            state["files"] += 1
            state["bytes"] += read
            if state["files"] % 100 == 0:
                print(
                    f"Verified {state['files']:,}/{len(expected):,} S3 objects",
                    flush=True,
                )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(verify, item) for item in expected.items()]
        for future in as_completed(futures):
            future.result()
    print(
        f"Verified {state['files']:,} S3 objects and {state['bytes']:,} bytes "
        f"for {config.slug} at {commit}"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=(
            "build",
            "upload",
            "upload-metadata",
            "verify-hub",
            "mirror-s3",
            "verify-s3",
        ),
    )
    parser.add_argument("release", choices=sorted(CONFIGS))
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--commit")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = CONFIGS[args.release]
    try:
        if args.command == "build":
            build(config, args.workers)
        elif args.command == "upload":
            upload(config, args.batch_size, args.limit)
        elif args.command == "upload-metadata":
            upload_metadata(config)
        elif args.command == "verify-hub":
            if not args.commit:
                raise ValueError("verify-hub requires --commit")
            verify_hub(config, args.commit, args.workers)
        elif args.command == "mirror-s3":
            if not args.commit:
                raise ValueError("mirror-s3 requires --commit")
            mirror_s3(config, args.commit, args.workers)
        else:
            if not args.commit:
                raise ValueError("verify-s3 requires --commit")
            verify_s3(config, args.commit, args.workers)
    except Exception as error:
        print(f"ERROR {error}", file=sys.stderr)
        traceback.print_exc()
        return 1
    return 0



if __name__ == "__main__":
    raise SystemExit(main())
