#!/usr/bin/env python3
"""Build and apply reproducible Hugging Face payload releases.

The command deliberately separates publishing from manifest cutover:

1. ``build`` creates release metadata and a hard-linked upload tree.
2. The operator uploads and verifies that tree, then records its Hub commit.
3. ``rewrite`` replaces bundled manifest entries with commit-pinned references.

Source payloads are never deleted by this tool.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import yaml


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PUBLISHING_ROOT = REPOSITORY_ROOT / "publishing" / "huggingface"
STAGING_ROOT = REPOSITORY_ROOT / ".hf-staging"
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")


@dataclass(frozen=True)
class ReleaseConfig:
    slug: str
    repo_id: str
    title: str
    description: str
    license_id: str
    roots: tuple[str, ...]
    release_tag: str


CONFIGS = {
    config.slug: config
    for config in (
        ReleaseConfig(
            slug="art",
            repo_id="daveherrald/echolake-art",
            title="EchoLake Atomic Red Team Telemetry",
            description=(
                "Native Windows telemetry from isolated Atomic Red Team executions, "
                "packaged for deterministic EchoLake replay."
            ),
            license_id="cc0-1.0",
            roots=("datasets/art",),
            release_tag="art-family-v1.0.0",
        ),
        ReleaseConfig(
            slug="ctid-micro-emulations",
            repo_id="daveherrald/echolake-ctid-micro-emulations",
            title="EchoLake CTID Micro-Emulation Telemetry",
            description=(
                "Native Windows telemetry captured from MITRE Center for Threat-Informed "
                "Defense micro-emulation plans."
            ),
            license_id="cc0-1.0",
            roots=(
                "datasets/ctid-log_clearing",
                "datasets/ctid-log_clearing_full",
                "datasets/ctid-named_pipes",
                "datasets/ctid-process_injection",
            ),
            release_tag="ctid-family-v1.0.0",
        ),
        ReleaseConfig(
            slug="cloud-data-exfiltration",
            repo_id="daveherrald/echolake-cloud-data-exfiltration",
            title="EchoLake Cloud Data Exfiltration",
            description=(
                "Native AWS, host, GitHub, and endpoint telemetry for a synthetic cloud "
                "credential-theft and data-exfiltration scenario."
            ),
            license_id="cc0-1.0",
            roots=("datasets/cloud-data-exfiltration",),
            release_tag="cloud-data-exfiltration-v1.0.0",
        ),
        ReleaseConfig(
            slug="currentis-operation-black-start",
            repo_id="daveherrald/echolake-currentis-operation-black-start",
            title="EchoLake Currentis Operation Black Start",
            description=(
                "Native multi-source telemetry for a synthetic agentic-AI-to-OT intrusion "
                "at a fictional utility."
            ),
            license_id="cc0-1.0",
            roots=("datasets/currentis-operation-black-start",),
            release_tag="currentis-operation-black-start-v1.0.0",
        ),
        ReleaseConfig(
            slug="paws-operation-yarn-ball",
            repo_id="daveherrald/echolake-paws-operation-yarn-ball",
            title="EchoLake PAWS Operation Yarn Ball",
            description=(
                "Native Windows, Squid, and Zeek telemetry for a synthetic Active Directory "
                "intrusion prelude."
            ),
            license_id="cc0-1.0",
            roots=("datasets/paws-operation-yarn-ball",),
            release_tag="paws-operation-yarn-ball-v1.0.0",
        ),
        ReleaseConfig(
            slug="php2shell",
            repo_id="daveherrald/echolake-php2shell",
            title="EchoLake php2shell",
            description=(
                "Native web and application telemetry from an authorized lab exercise of "
                "the PHP2SHELL pre-RINIT multipart vulnerabilities."
            ),
            license_id="cc0-1.0",
            roots=("datasets/php2shell",),
            release_tag="php2shell-v1.0.0",
        ),
    )
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest_paths(config: ReleaseConfig) -> list[Path]:
    manifests: set[Path] = set()
    for root_value in config.roots:
        root = REPOSITORY_ROOT / root_value
        manifests.update(root.rglob("dataset.yaml"))
    return sorted(manifests)


def collect(config: ReleaseConfig) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    lock_path = PUBLISHING_ROOT / "releases.lock.json"
    releases = json.loads(lock_path.read_text())["releases"] if lock_path.exists() else {}
    locked = releases.get(config.slug)
    for manifest in manifest_paths(config):
        authored = yaml.safe_load(manifest.read_text(encoding="utf-8")) or {}
        metadata = authored.get("metadata") or {}
        dataset_name = str(metadata.get("name") or manifest.parent.name)
        dataset_version = str(metadata.get("version") or "1.0.0")
        files = authored["files"]
        bundled = files.get("bundled") or []
        references = files.get("references") or []
        if bool(bundled) == bool(references):
            raise ValueError(f"expected one payload layout in {manifest}")
        for item in bundled or references:
            if references:
                if not locked or locked["repo_id"] != config.repo_id:
                    raise ValueError(f"missing matching lock for {manifest}")
                prefix = (
                    f"https://huggingface.co/datasets/{config.repo_id}/resolve/"
                    f"{locked['commit']}/releases/{dataset_name}/{dataset_version}/"
                )
                if not item["uri"].startswith(prefix):
                    raise ValueError(f"unexpected release URL in {manifest}")
                relative_payload = Path(item["uri"][len(prefix):])
            else:
                relative_payload = Path(item["path"])
            if relative_payload.is_absolute() or ".." in relative_payload.parts:
                raise ValueError(f"invalid payload path in {manifest}")
            source = manifest.parent / relative_payload
            if not source.is_file():
                raise ValueError(f"missing source payload: {source}")
            digest = sha256(source)
            if references and item.get("checksum") != f"sha256:{digest}":
                raise ValueError(f"source checksum mismatch: {source}")
            path_in_repo = (
                Path("releases")
                / dataset_name
                / dataset_version
                / relative_payload
            ).as_posix()
            records.append(
                {
                    "dataset": dataset_name,
                    "dataset_version": dataset_version,
                    "manifest": manifest.relative_to(REPOSITORY_ROOT).as_posix(),
                    "source": source.relative_to(REPOSITORY_ROOT).as_posix(),
                    "authored_path": relative_payload.as_posix(),
                    "path_in_repo": path_in_repo,
                    "sha256": digest,
                    "bytes": source.stat().st_size,
                    "event_count": item.get("event_count"),
                    "sourcetype": item.get("sourcetype"),
                }
            )
    if not records:
        raise ValueError(f"no payloads found for {config.slug}")
    return records


def card(config: ReleaseConfig, records: list[dict[str, Any]]) -> str:
    dataset_count = len({record["dataset"] for record in records})
    total_bytes = sum(record["bytes"] for record in records)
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

This repository is the immutable payload distribution layer for
[{config.title}](https://github.com/daveherrald/echolake-datasets). The GitHub
catalog carries the authored manifests, provenance, environment documentation,
detection content, and replay instructions. The files here remain in their native
compressed formats so byte identity and parser behavior are preserved.

## Release contents

- Datasets: {dataset_count:,}
- Payload files: {len(records):,}
- Compressed bytes: {total_bytes:,}
- Integrity: `SHA256SUMS` and `release.json`
- License: {config.license_id}

EchoLake manifests use full 40-character Hub commit URLs and verify every file
against its authored SHA-256. Human-readable tags identify releases, but replay
does not depend on a mutable branch or tag.

## Safety and provenance

The public payload is mirrored separately in Amazon S3. No customer data is
included. Consult the GitHub catalog for dataset-specific collection methods,
limitations, upstream attribution, and license details.
"""


def write_if_changed(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return
    path.write_text(content, encoding="utf-8")


def link_if_identical(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        if destination.stat().st_size != source.stat().st_size:
            raise ValueError(f"staging conflict: {destination}")
        if sha256(destination) != sha256(source):
            raise ValueError(f"staging checksum conflict: {destination}")
        return
    os.link(source, destination)


def build(config: ReleaseConfig) -> None:
    records = collect(config)
    publishing = PUBLISHING_ROOT / config.slug
    release = {
        "schema_version": "1.0.0",
        "repo_id": config.repo_id,
        "release_tag": config.release_tag,
        "source_repository": "https://github.com/daveherrald/echolake-datasets",
        "source_revision": "pre-huggingface-cutover-2026-12-16",
        "generated": date.today().isoformat(),
        "dataset_count": len({record["dataset"] for record in records}),
        "file_count": len(records),
        "total_bytes": sum(record["bytes"] for record in records),
        "files": records,
    }
    if (publishing / "release.json").exists():
        previous = load_release(config)
        if previous["release_tag"] == config.release_tag:
            release["generated"] = previous["generated"]
            if previous != release:
                raise ValueError("release contents changed, assign a new release tag")
    readme = card(config, records)
    sums = "".join(
        f"{record['sha256']}  {record['path_in_repo']}\n" for record in records
    )
    write_if_changed(publishing / "README.md", readme)
    write_if_changed(
        publishing / "release.json",
        json.dumps(release, indent=2, sort_keys=True) + "\n",
    )
    write_if_changed(publishing / "SHA256SUMS", sums)

    staging = STAGING_ROOT / config.slug
    for name in ("README.md", "release.json", "SHA256SUMS"):
        link_if_identical(publishing / name, staging / name)
    for record in records:
        link_if_identical(
            REPOSITORY_ROOT / record["source"],
            staging / record["path_in_repo"],
        )

    print(
        f"Built {config.slug}: {release['dataset_count']:,} dataset(s), "
        f"{release['file_count']:,} payload(s), {release['total_bytes']:,} bytes"
    )
    print(f"Publishing metadata: {publishing}")
    print(f"Upload tree: {staging}")


def load_release(config: ReleaseConfig) -> dict[str, Any]:
    path = PUBLISHING_ROOT / config.slug / "release.json"
    if not path.is_file():
        raise ValueError(f"build release metadata first: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def verify_local(config: ReleaseConfig) -> None:
    release = load_release(config)
    failed = 0
    for record in release["files"]:
        source = REPOSITORY_ROOT / record["source"]
        actual = sha256(source)
        if actual != record["sha256"]:
            failed += 1
            print(
                f"ERROR {source}: expected {record['sha256']}, got {actual}",
                file=sys.stderr,
            )
    if failed:
        raise ValueError(f"{failed} local payload checksum(s) failed")
    print(
        f"Verified {len(release['files']):,} local payload(s) for {config.slug}"
    )


def transformed_manifest(
    path: Path,
    records: list[dict[str, Any]],
    repo_id: str,
    commit: str,
) -> str:
    text = path.read_text(encoding="utf-8")
    references = yaml.safe_load(text)["files"].get("references") or []
    if references:
        if len(references) != len(records):
            raise ValueError(f"reference count mismatch in {path}")
        prefix = f"https://huggingface.co/datasets/{repo_id}/resolve/"
        for ref, record in zip(references, records):
            uri = ref["uri"]
            revision, _, target = uri.removeprefix(prefix).partition("/")
            if (not uri.startswith(prefix) or not COMMIT_PATTERN.fullmatch(revision)
                    or target != record["path_in_repo"]
                    or ref["checksum"] != "sha256:" + record["sha256"]
                    or text.count(uri) != 1):
                raise ValueError(f"unexpected release reference in {path}")
            text = text.replace(uri, f"{prefix}{commit}/{target}")
        return text
    lines = text.splitlines(keepends=True)
    files_index = next(
        (index for index, line in enumerate(lines) if line.rstrip() == "files:"),
        None,
    )
    if files_index is None:
        raise ValueError(f"files block not found: {path}")
    bundled_index = next(
        (
            index
            for index in range(files_index + 1, len(lines))
            if lines[index].rstrip() == "  bundled:"
        ),
        None,
    )
    if bundled_index is None:
        raise ValueError(f"files.bundled block not found: {path}")
    block_end = next(
        (
            index
            for index in range(bundled_index + 1, len(lines))
            if lines[index].strip() and not lines[index].startswith((" ", "\t"))
        ),
        len(lines),
    )
    entry_starts = [
        index
        for index in range(bundled_index + 1, block_end)
        if lines[index].startswith(("  - path:", "  - {path:"))
    ]
    if len(entry_starts) != len(records):
        raise ValueError(
            f"{path}: found {len(entry_starts)} text entries, expected {len(records)}"
        )

    replacement = ["  bundled: []\n", "  references:\n"]
    for position, start in enumerate(entry_starts):
        end = entry_starts[position + 1] if position + 1 < len(entry_starts) else block_end
        record = records[position]
        inline = lines[start].startswith("  - {path:")
        if inline:
            original_path = lines[start].split(":", 1)[1].split(",", 1)[0].strip()
        else:
            original_path = lines[start].split(":", 1)[1].strip()
        if original_path != record["authored_path"]:
            raise ValueError(
                f"{path}: entry order mismatch, {original_path!r} != "
                f"{record['authored_path']!r}"
            )
        uri = (
            f"https://huggingface.co/datasets/{repo_id}/resolve/{commit}/"
            f"{record['path_in_repo']}"
        )
        entry = list(lines[start:end])
        if inline:
            line = entry[0].rstrip("\n")
            if not line.endswith("}"):
                raise ValueError(f"invalid inline bundled entry: {path}")
            line = line.replace(
                f"  - {{path: {original_path}",
                f"  - {{uri: {uri}",
                1,
            )
            entry[0] = (
                f"{line[:-1]}, checksum: sha256:{record['sha256']}}}\n"
            )
        else:
            entry[0] = f"  - uri: {uri}\n"
            if any(line.startswith("    checksum:") for line in entry):
                raise ValueError(f"unexpected existing checksum in bundled entry: {path}")
            entry.append(f"    checksum: sha256:{record['sha256']}\n")
        replacement.extend(entry)

    return "".join(lines[:bundled_index] + replacement + lines[block_end:])


def rewrite(config: ReleaseConfig, commit: str, dry_run: bool) -> None:
    if not COMMIT_PATTERN.fullmatch(commit):
        raise ValueError("commit must be a full 40-character lowercase SHA")
    release = load_release(config)
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in release["files"]:
        grouped[record["manifest"]].append(record)
    changed = 0
    for manifest_value, records in sorted(grouped.items()):
        manifest = REPOSITORY_ROOT / manifest_value
        updated = transformed_manifest(manifest, records, config.repo_id, commit)
        current = manifest.read_text(encoding="utf-8")
        if updated == current:
            continue
        changed += 1
        if not dry_run:
            manifest.write_text(updated, encoding="utf-8")
            authored = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            files = authored["files"]
            if files.get("bundled") != []:
                raise ValueError(f"post-write bundled validation failed: {manifest}")
            if len(files.get("references") or []) != len(records):
                raise ValueError(f"post-write reference validation failed: {manifest}")
    action = "Would rewrite" if dry_run else "Rewrote"
    print(f"{action} {changed:,} manifest(s) for {config.slug}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "verify-local", "rewrite"))
    parser.add_argument("release", choices=sorted(CONFIGS))
    parser.add_argument("--commit")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = CONFIGS[args.release]
    try:
        if args.command == "build":
            build(config)
        elif args.command == "verify-local":
            verify_local(config)
        else:
            if args.commit is None:
                raise ValueError("rewrite requires --commit")
            rewrite(config, args.commit, args.dry_run)
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as error:
        print(f"ERROR {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
