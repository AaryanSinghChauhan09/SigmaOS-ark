# SigmaOS-ark

Archive extractor — tar/zip listing and extraction

**Status:** Beta · stability `scaffold` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `ark-engine`, `ark-cli`
- **Depends on:** none declared
- **Test evidence:** `cargo test: 12 tests green; GNU tar/python-tarfile/unzip interop verified`
- **Next milestone:** zip64/bzip2/zstd formats; GUI frontend; xattr/ACL preservation

## Overview

Archive manager engine + CLI for SigmaOS — list, extract, create, and
test `.tar`, `.tar.gz`/`.tgz`, and `.zip` archives. Inspired by KDE Ark /
File Roller / GNOME Engrampa; clean-room Rust implementation.

## Features

- **Formats**: plain ustar tar (hand-rolled reader/writer with GNU
  longname `L` + pax `x` extended-header support), gzip-compressed tar
  via `flate2`, deflate zip via the `zip` crate.
- **Format detection**: extension first, magic-byte sniffing fallback
  (`1f 8b` gzip, `PK` zip) for extensionless files.
- **Safe extraction**: `safe_member_path` rejects absolute paths, `..`
  traversal, and Windows drive/UNC; tar symlinks with absolute/traversal
  targets are skipped; `--force`/`-f` controls overwrite; destination
  must be an existing directory.
- **Mode/mtime preservation** on unix (tar mode & zip `unix_mode`).
- **Integrity test**: full decompress/decode pass — gzip stream CRC +
  zip per-entry CRC verification.
- Zero config, no daemon.

## CLI

```sh
sigmaos-ark list <archive>              # members: kind size mode mtime name
sigmaos-ark extract <archive> <dir>     # safe extract (--force to overwrite)
sigmaos-ark create <out> <inputs…>      # format from extension (.tar/.tgz/.zip)
sigmaos-ark create out.tar -z <inputs>  # gzip tar via flag
sigmaos-ark test <archive>              # integrity check
sigmaos-ark info <archive>              # format/members/payload summary
sigmaos-ark formats                     # supported format list
```

Exit codes: 0 ok, 1 error, 2 usage.

## Library

```rust
use sigmaos_ark_lib as ark;
let entries = ark::list(Path::new("a.tar.gz"))?;
ark::extract(Path::new("a.zip"), Path::new("/tmp/out"), true)?;
ark::create(Path::new("b.tar"), &[path], None, ark::TarCompression::None)?;
ark::test(Path::new("b.tar"))?;
```

## Honest limits

- zip: deflate only (no bzip2/zstd/lzma/AES); symlink entries not
  materialized; zip64 handled by the `zip` crate.
- tar: no sparse files, no multi-volume, no incremental; pax only honors
  `path`/`mtime` overrides.
- `test` on plain tar validates structure, not per-file checksums
  (tar has none); gzip/zip CRCs are fully verified.
- Extraction preserves modes but not ownership/xattrs/ACLs.
- No GUI, no archive-comment editing, no remote archives.

## Verification

- `cargo test` — 12 tests (7 unit: tar/tgz/zip round-trips, traversal
  rejection, no-overwrite, magic detection, corrupt input; 5 CLI).
- Interop-verified: GNU tar 1.35 reads our tar+tgz; Python tarfile reads
  our tar; `unzip -l` reads our zip; our reader lists GNU tar output.

## See Also

- `SigmaOS-fileroller`-inspired scope; pairs with `SigmaOS-path-monitor`.

## Links

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-ark)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
