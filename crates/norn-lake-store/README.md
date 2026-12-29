# norn-lake-store

Lake segment manifests, block digests and reader pins. Ring 1: depends on `norn-canonical` for manifest bytes and on no other Norn crate. It performs no I/O and compiles for `wasm32-unknown-unknown`. See the [Rust API](src/lib.rs) and [tests](src/tests.rs).

Everything is in [manifest](src/manifest.rs):

- `SegmentManifest` is the canonical list of segments at one generation. Validation refuses unsafe paths, reserved names and wrong generations.
- `BlockDigestIndex` holds the digest of each block. `verify_block` refuses bytes whose digest differs, and `covering_blocks` names the blocks that hold a byte range.
- `ReaderPinRegistry` records which generations readers still hold, so garbage collection keeps what they can see.

[norn-cell-rivet](../norn-cell-rivet/README.md) stores the segments and the manifest, fetches blocks and caches them. It must call `verify_block` before using fetched bytes. This crate never reads or writes a cell.
