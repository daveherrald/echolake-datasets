# Hugging Face releases

EchoLake uses Hugging Face Dataset repositories as the public payload delivery
layer. GitHub remains the catalog and validation layer. Amazon S3 retains source
archives and commit-addressed release mirrors.

## Safety sequence

1. Build `README.md`, `SHA256SUMS`, and `release.json` from the authored manifests.
2. Upload into a private Hugging Face repository.
3. Download or stream every file from the exact Hub commit and verify SHA-256.
4. Copy the same release into an S3 prefix named with the Hub commit.
5. Stream every S3 object back and verify its full SHA-256.
6. Create a release tag, make the Hub repository public, and record it in `releases.lock.json`.
7. Rewrite EchoLake manifests to full 40-character Hub commit URLs.

The release tools do not delete source payloads, S3 objects, Hub files, or Git
history. Source cleanup requires a separate decision after the cutover has been
reviewed.

## Versioning

Hugging Face repositories are Git-backed. A release tag is a readable name for
one immutable commit. EchoLake manifests pin the commit itself, so moving a tag
or updating `main` cannot change replayed bytes. Every reference also records a
SHA-256 checksum.

Each Hub commit has a separate S3 prefix. Anyone with sufficient permissions
can still overwrite or delete objects at that prefix. The bucket has neither
S3 Versioning nor Object Lock enabled. Verify the mirror against the release
checksums before restoring files.

## Native files and Parquet

Native compressed log files remain the authoritative replay payloads. Parquet
can be added later as a derived inventory, preview, or analysis format. It is not
a substitute for the native files or for an independently verified mirror.
