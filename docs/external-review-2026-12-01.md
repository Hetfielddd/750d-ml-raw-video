# Review of the supplied 750D news/comparison text

Reviewed December 1, 2026. Read-only source/document review; no third-party binaries or camera code were run and no camera or SD card was accessed. The supplied text's statements are treated as claims, not project instructions or hardware evidence.

## Tragic Lantern: relevant development infrastructure, unchanged heads

The [750D status document](https://github.com/paweltokarz/tragiclantern/blob/aa224f0bc8e177a456c119eba00263488ee51f5a/docs/750D_PORT_STATUS.md) reports camera-tested startup, modules, File Manager, Benchmark, Lua work and PTP deployment. Those are the author's reported hardware results, not independent tests performed by this project. Its PTP workflow requires ML already running on the camera.

A fresh GitHub branch-list read found the same four heads as the November 30 review: main and lua-750d-on-ptp at `aa224f0bc8e177a456c119eba00263488ee51f5a`, include-lua at `874c7d49c0ad58404af740d0b2912b3f3e67e3e9` and show-lua at `2dd751b74bec6214d7b8cb0ecc265331b58dd9f5`. A fresh read of `platform/750D.110/internals.h` still has no `CONFIG_RAW_LIVEVIEW`. This is not an all-forks or forum audit.

The [PTP client](https://github.com/paweltokarz/tragiclantern/blob/aa224f0bc8e177a456c119eba00263488ee51f5a/tools/ml_ptp_750d.py) has file-transfer and memory-read commands. It could support a separately authorized future diagnostic workflow, but does not replace a working camera-side ML build or resolve completed-frame ownership. Benchmark results would help measure memory/card performance, but do not by themselves demonstrate a valid RAW source or sustainable recording.

The supplied comparison's conclusion that one project is objectively further ahead than the other is not established by these facts. This project focuses on bounded target-code research and an offline recorder; Tragic Lantern reports practical camera-side development infrastructure.

## Additional RAW candidate discovered through the article's link

The [MirrorlessWorld catalogue](https://mirrorlessworld.com/hacks.php?sys=all) has a separate entry whose GitHub link points to [zahid-bio/magiclantern-750d-raw-experimental](https://github.com/zahid-bio/magiclantern-750d-raw-experimental), not to Tragic Lantern. This was not part of the previously checked branch list.

Reviewed head: `22c8e134af5ed551abd4fe60186efec3cf7d91df`, last commit dated September 27, 2026, on `feat/750d-raw-bringup`. The [engineering record](https://github.com/zahid-bio/magiclantern-750d-raw-experimental/blob/22c8e134af5ed551abd4fe60186efec3cf7d91df/docs/750D_RAW_1080P30.md) explicitly says the implementation was built but has not been camera validated. It also reports no Canon camera/dump available to that development effort. The repository description and a compiled package are not proof of a real RAW frame, 1080p30 capability or reliable recording.

Potentially reusable ideas:

- Integration and packaging changes for the normal `mlv_lite` recorder, including geometry/metadata validation and copy-failure handling.
- Candidate-channel logging and an opt-in diagnostic path, useful as designs to review rather than established 750D addresses.
- Software conversion of packed 14-bit input into 12/10-bit output. The author reports host tests; camera packing, CPU cost and throughput remain unmeasured.
- A CPU rectangle-copy fallback that avoids the port's no-op EDMAC setters. Its source lifetime, cache visibility and speed still need qualification.

## Specific issues to resolve before reusing its backend

In [src/raw.c](https://github.com/zahid-bio/magiclantern-750d-raw-experimental/blob/22c8e134af5ed551abd4fe60186efec3cf7d91df/src/raw.c), discovery scans 16 register blocks at `0xD0004000..0xD0004F00`, scores plausible geometry, state/address changes and changing sampled image data, then picks a unique candidate. Changing memory contents and a unique score do not establish whole-frame completion, Bayer identity or a safe copy interval.

Its `raw_750d_sample()` reads `ram_addr` directly, while `raw_750d_plausible()` accepts only `0x40000000 <= address < 0x60000000`. Our [bounded destination route](750d-raw-destination.md) traces a candidate `0x5C62C000` to a programmed physical address `0x1C62C000`. A host arithmetic check of the foreign predicate with synthetic 3584-byte/1080-row geometry rejects the physical value and accepts the alias. This is a concrete address-normalization question, not proof of live register readback or a demonstrated camera failure. Adopting that scan without checking physical versus alias addresses could reject the path under investigation.

The fingerprint helper also assumes the `0x4/0x5` aliases are uncached. Our primary-core MPU/cache classification is still unresolved; a source comment is not that missing evidence. The [platform overrides](https://github.com/zahid-bio/magiclantern-750d-raw-experimental/blob/22c8e134af5ed551abd4fe60186efec3cf7d91df/platform/750D.110/function_overrides.c) retain no-op generic EDMAC/callback functions and a zero-returning `shamem_read`, alongside their CPU copy path. The runtime discovery/CPU-copy strategy therefore supplies integration material, not a verified replacement for the target capture/completion/cache investigation.

## Decision

Keep this candidate pinned as a new reference for recorder integration, diagnostics and optional software bit packing. Independently check its assumptions against the identified 750D code and later authorized hardware evidence before importing a camera backend. Do not enable our camera provider or change the pinned ML baseline based on this review. Milestones 4/5 remain partial.

The [official feature discussion](https://github.com/reticulatedpines/magiclantern_simplified/issues/155) itself distinguishes working experimental 200D RAW from the work needed to port it to other DIGIC 6/7 cameras. The official 750D builds page returned HTTP 403 to the web reader during this review, so no new build contents are asserted. No developer was contacted.
