#!/usr/bin/env python3
"""Download HTTP dataset references and verify their authored SHA-256 values."""

from __future__ import annotations

import argparse
import hashlib
import ssl
import sys
import time
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

import certifi
import yaml


CHUNK_SIZE = 1 << 20
USER_AGENT = "echolake-datasets-remote-verifier/1.0"
TLS_CONTEXT = ssl.create_default_context(cafile=certifi.where())


def discover_manifests(paths: list[Path]) -> list[Path]:
    manifests: set[Path] = set()
    for path in paths:
        resolved = path.expanduser().resolve()
        if resolved.is_dir():
            manifests.update(resolved.rglob("dataset.yaml"))
        elif resolved.name == "dataset.yaml" and resolved.is_file():
            manifests.add(resolved)
        else:
            raise ValueError(f"not a dataset manifest or directory: {path}")
    return sorted(manifests)


def load_references(path: Path) -> list[dict[str, Any]]:
    authored = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(authored, dict):
        raise ValueError("manifest must contain a top-level mapping")
    files = authored.get("files")
    if not isinstance(files, dict):
        return []
    references = files.get("references")
    if references is None:
        return []
    if not isinstance(references, list):
        raise ValueError("files.references must be a list")
    return [item for item in references if isinstance(item, dict)]


def verify_reference(
    uri: str,
    expected: str,
    timeout: float,
    attempts: int = 4,
) -> tuple[int, str]:
    if not expected.startswith("sha256:"):
        raise ValueError(f"unsupported checksum: {expected!r}")
    last_error: Exception | None = None
    for attempt in range(attempts):
        request = Request(uri, headers={"User-Agent": USER_AGENT})
        digest = hashlib.sha256()
        size = 0
        try:
            with urlopen(request, timeout=timeout, context=TLS_CONTEXT) as response:
                while chunk := response.read(CHUNK_SIZE):
                    digest.update(chunk)
                    size += len(chunk)
        except (OSError, TimeoutError) as error:
            last_error = error
            if attempt + 1 < attempts:
                time.sleep(min(2**attempt, 4))
                continue
            raise
        actual = f"sha256:{digest.hexdigest()}"
        if actual != expected:
            raise ValueError(f"checksum mismatch: expected {expected}, got {actual}")
        return size, actual
    assert last_error is not None
    raise last_error


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        help="dataset.yaml files or directories containing them",
    )
    parser.add_argument("--timeout", type=float, default=120.0)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        manifests = discover_manifests(args.paths)
    except ValueError as error:
        print(f"ERROR {error}", file=sys.stderr)
        return 2

    checked = 0
    failed = 0
    for manifest in manifests:
        try:
            references = load_references(manifest)
        except (OSError, UnicodeError, ValueError, yaml.YAMLError) as error:
            print(f"ERROR {manifest}: {error}", file=sys.stderr)
            failed += 1
            continue
        for index, reference in enumerate(references):
            uri = reference.get("uri")
            checksum = reference.get("checksum")
            if not isinstance(uri, str) or not uri.startswith(("http://", "https://")):
                continue
            if not isinstance(checksum, str):
                print(
                    f"ERROR {manifest} reference {index}: missing checksum",
                    file=sys.stderr,
                )
                failed += 1
                continue
            try:
                size, _ = verify_reference(uri, checksum, args.timeout)
            except Exception as error:
                print(
                    f"ERROR {manifest} reference {index}: {uri}: {error}",
                    file=sys.stderr,
                )
                failed += 1
                continue
            checked += 1
            print(f"OK {manifest} reference {index}: {size:,} bytes")

    print(f"Verified {checked:,} HTTP payload(s); {failed:,} failure(s).")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
