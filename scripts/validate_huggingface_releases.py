#!/usr/bin/env python3
"""Validate the local lock for commit-pinned Hugging Face dataset releases."""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
LOCK_PATH = REPOSITORY_ROOT / "publishing" / "huggingface" / "releases.lock.json"
URL_PATTERN = re.compile(
    r"^https://huggingface\.co/datasets/"
    r"(?P<repo>[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*)/"
    r"resolve/(?P<commit>[0-9a-f]{40})/(?P<path>[^?#]+)$"
)
CHECKSUM_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")


def load_lock() -> dict[str, Any]:
    value = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ValueError("Hugging Face release lock must use schema_version 1")
    releases = value.get("releases")
    if not isinstance(releases, dict) or not releases:
        raise ValueError("Hugging Face release lock contains no releases")
    return value


def main() -> int:
    try:
        lock = load_lock()
        pairs: dict[tuple[str, str], str] = {}
        for slug, release in lock["releases"].items():
            if not isinstance(release, dict):
                raise ValueError(f"release lock entry is not a mapping: {slug}")
            repo_id = release.get("repo_id")
            commit = release.get("commit")
            tag = release.get("tag")
            s3_prefix = release.get("s3_prefix")
            if not isinstance(repo_id, str) or repo_id.count("/") != 1:
                raise ValueError(f"invalid repo_id in release lock: {slug}")
            if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
                raise ValueError(f"invalid commit in release lock: {slug}")
            if not isinstance(tag, str) or not tag:
                raise ValueError(f"missing tag in release lock: {slug}")
            expected_prefix = (
                f"s3://echolake-datasets/hf-mirror/{repo_id.split('/', 1)[1]}/"
                f"{commit}/"
            )
            if s3_prefix != expected_prefix:
                raise ValueError(
                    f"S3 prefix differs for {slug}: {s3_prefix!r} != {expected_prefix!r}"
                )
            pair = (repo_id, commit)
            if pair in pairs:
                raise ValueError(f"duplicate release pair for {slug} and {pairs[pair]}")
            pairs[pair] = slug

            publishing = REPOSITORY_ROOT / "publishing" / "huggingface" / slug
            release_path = publishing / "release.json"
            sums_path = publishing / "SHA256SUMS"
            if release_path.exists() != sums_path.exists():
                raise ValueError(f"partial publishing metadata for {slug}")
            if release_path.exists():
                metadata = json.loads(release_path.read_text(encoding="utf-8"))
                if metadata.get("repo_id") != repo_id:
                    raise ValueError(f"publishing repo_id differs for {slug}")
                file_count = metadata.get("file_count")
                if not isinstance(file_count, int) or file_count < 1:
                    raise ValueError(f"invalid publishing file_count for {slug}")
                sum_count = sum(
                    bool(line.strip())
                    for line in sums_path.read_text(encoding="utf-8").splitlines()
                )
                if sum_count != file_count:
                    raise ValueError(
                        f"SHA256SUMS count differs for {slug}: {sum_count} != {file_count}"
                    )

        used: Counter[tuple[str, str]] = Counter()
        for manifest_path in sorted((REPOSITORY_ROOT / "datasets").rglob("dataset.yaml")):
            manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError(f"manifest is not a mapping: {manifest_path}")
            references = (manifest.get("files") or {}).get("references") or []
            for index, reference in enumerate(references):
                if not isinstance(reference, dict):
                    continue
                uri = reference.get("uri")
                if not isinstance(uri, str) or not uri.startswith(
                    "https://huggingface.co/datasets/"
                ):
                    continue
                match = URL_PATTERN.fullmatch(uri)
                if not match:
                    raise ValueError(
                        f"invalid Hub URL in {manifest_path} reference {index}: {uri}"
                    )
                checksum = reference.get("checksum")
                if not isinstance(checksum, str) or not CHECKSUM_PATTERN.fullmatch(checksum):
                    raise ValueError(
                        f"invalid Hub checksum in {manifest_path} reference {index}"
                    )
                pair = (match.group("repo"), match.group("commit"))
                if pair not in pairs:
                    raise ValueError(
                        f"Hub reference is absent from release lock in {manifest_path}: "
                        f"{pair[0]} at {pair[1]}"
                    )
                used[pair] += 1

        unused = [slug for pair, slug in pairs.items() if not used[pair]]
        if unused:
            raise ValueError(f"release lock entries have no manifest references: {unused}")
        print(
            f"Validated {sum(used.values()):,} Hugging Face references across "
            f"{len(pairs):,} locked releases."
        )
        return 0
    except (OSError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError) as error:
        print(f"ERROR {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
