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


def inventory(directory: Path, release: dict[str, str]) -> dict[str, str]:
    metadata = json.loads((directory / "release.json").read_text(encoding="utf-8"))
    if metadata["repo_id"] != release["repo_id"] or metadata["release_tag"] != release["tag"]:
        raise ValueError(f"release identity differs in {directory}")
    records = metadata["files"]
    expected = {item["path_in_repo"]: "sha256:" + item["sha256"] for item in records}
    if not expected or len(expected) != len(records) or len(records) != metadata["file_count"]:
        raise ValueError(f"duplicate paths or incorrect file count in {directory}")
    if sum(item["bytes"] for item in records) != metadata["total_bytes"]:
        raise ValueError(f"incorrect total bytes in {directory}")
    sums = (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    if sorted(sums) != sorted(f"{item['sha256']}  {item['path_in_repo']}" for item in records):
        raise ValueError(f"SHA256SUMS disagrees with release.json in {directory}")
    return expected


def check_docs(directory: Path, urls: set[str]) -> None:
    folders = {url.replace("/resolve/", "/tree/").rsplit("/", 1)[0] for url in urls}
    for path in (directory / "README.md", directory / "rules/sigma/README.md"):
        if not path.exists():
            continue
        links = set(re.findall(r"\]\(([^)\n]+)\)", path.read_text(encoding="utf-8")))
        for link in links:
            if ("/resolve/" in link or link.endswith(".gz")) and link not in urls:
                raise ValueError(f"stale download link in {path}: {link}")
        if path.parent == directory and directory.parent.name == "datasets":
            if not folders.issubset(links):
                raise ValueError(f"missing pinned Hugging Face folder in {path}")
        if path.parent == directory and directory.parent.name == "art" and not urls <= links:
            raise ValueError(f"missing ART downloads in {path}")


def main() -> int:
    try:
        lock = load_lock()
        pairs: dict[tuple[str, str], str] = {}
        inventories = {}
        seen = set()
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
            inventories[pair] = inventory(publishing, release)

        used: Counter[tuple[str, str]] = Counter()
        for manifest_path in sorted((REPOSITORY_ROOT / "datasets").rglob("dataset.yaml")):
            manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError(f"manifest is not a mapping: {manifest_path}")
            references = (manifest.get("files") or {}).get("references") or []
            urls = set()
            for index, reference in enumerate(references):
                if not isinstance(reference, dict):
                    raise ValueError(f"invalid reference in {manifest_path}")
                uri = reference.get("uri")
                if not isinstance(uri, str) or not uri.startswith(
                    "https://huggingface.co/datasets/"
                ):
                    raise ValueError(f"expected Hugging Face reference in {manifest_path}: {uri}")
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
                target = match.group("path")
                if inventories[pair].get(target) != checksum:
                    raise ValueError(f"unknown path or checksum mismatch in {manifest_path}: {uri}")
                seen.add((pair, target))
                urls.add(uri)
                used[pair] += 1
            if urls:
                check_docs(manifest_path.parent, urls)

        missing = {(pair, path) for pair, items in inventories.items() for path in items} - seen
        if missing:
            raise ValueError(f"{len(missing)} unreferenced release files, including {min(missing)}")

        unused = [slug for pair, slug in pairs.items() if not used[pair]]
        if unused:
            raise ValueError(f"release lock entries have no manifest references: {unused}")
        print(
            f"Validated {sum(used.values()):,} Hugging Face references across "
            f"{len(pairs):,} locked releases."
        )
        return 0
    except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError) as error:
        print(f"ERROR {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
