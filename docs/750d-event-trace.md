# Research event journal for a future single-frame diagnostic

Reviewed December 4, 2026. Original diagnostic source, an optional ML hook patch, and a complete privately linked diagnostic core ELF are available for PC verification. This is a QEMU-configured research core, **not a camera boot/install package**. No loader, installer, camera execution or SD access occurred.

## Purpose

The recorder still lacks a qualified completed-frame source. This journal prepares observations of primary event order and visible address/RAW-state changes. It is not a RAW recorder or a completed-frame detector.

It records bounded before/after pairs around Canon's original state transition for EVF inputs 3/4/5 in old states 3..6. The hook selects the actual platform EVF object with `self == EVF_STATE`. Original transition arguments and return values are retained. No RAW configuration, DMA redirection, camera-source gate or ordinary VSYNC feature is enabled.

Snapshots contain the VD counter before/after sampling, RAW preparation candidate, three configuration pointer words, format flag, width, height, RAW-enable flag, counter-restriction flag and requested tag. Pointer values are recorded, never dereferenced as pixels. The sampler reads reviewed primary-RAM locations, not MMIO or peer image memory. These bindings still lack validation on the owner's camera.

Version 3 also records the original state-transition context argument, Canon's published context pointer at `0x4AF4`, the separate global parameter flag at `0x26BC8`, the selected mode index and qualified handler-context fields. The hook passes the original context argument and state-object identity to the observer without changing Canon's transition arguments. Before/after observations retain the same original context argument even if the publication changes during the transition.

The [handler context and global block](750d-evf-owner-flags.md) are distinct. The observer reads context +52/+80/+84/+88 only when its argument equals the nonzero Canon publication, passes alignment/address filtering, and context +12 matches the state object. The filter admits only aligned low addresses in `[0x10000,0x20000000-200]` and the corresponding bit-30 alias window, excluding the global block and self-as-context. It does not normalize an admitted pointer before reading it. This is a conservative arithmetic admission window, **not a verified live MPU map, allocation-size check, cache contract or hardware safety validation**. A publication/link match alone does not certify a source lease. Unsupported addresses and mismatches leave context fields unread and explicitly unavailable in the inspector; they are not reported as observed zeros.

The bracket counter's final read occurs after the additional context observations. Reentry, mismatched return tokens and returns after stopping do not take another snapshot. A nested entry cannot replace the outer pair's saved context/state-object identity.

Matching bracket counters do not prove an atomic snapshot, a sensor-frame identity, RAW image completion or cache visibility. There is no timestamp source; the journal cannot measure a copying interval or peer DMA completion. A RAW-enable flag observation is not proof that a sensor transfer occurred.

## Control and stopped-file export

The normal baseline has no `CONFIG_750D_CAPTURE_TRACE` flag. The diagnostic core enables that hook but its collector is initially **off**. Its initialization registers a Debug-menu entry only: it does not arm, sample addresses or access files on boot.

The source menu has three explicit actions:

- Start event log: arm up to 64 complete transition pairs in memory.
- Stop event log: stop without writing a file.
- Save stopped log: export a frozen journal to a new numbered `ML/LOGS/EVF0000.BIN`-style path.

The raw collector API still requires serialization. Its integration adapter now supplies bounded primary-core IRQ/FIQ guards for arm/cancel/status and pair updates. The original Canon transition runs after the incoming mask bits have been restored. This protects the primary journal, not cross-core image ownership. A reentrant transition stops collection and cannot be published as a complete pair.

Export pins a stopped journal against rearming until its writer callback returns. File operations run outside those critical sections. Export rejects a masked-IRQ caller, non-task CPU modes and the reviewed primary IRQ-context flag. Partial writes advance only by the accepted count; zero, negative or oversized returns fail and release the pin. A failed export can be retried. Unused/unfinished entries are exported as zero bytes rather than leaking earlier records.

The menu chooses an unused numbered filename and preserves pre-existing zero-byte logs in the tested path. It uses ML's existing FIO wrappers and retains partial files when saving fails. It does not report a save as successful unless the byte count and post-close length match. This is not a power-loss durability guarantee or atomic exclusive-create proof: Canon FIO and the real filesystem remain unvalidated by these PC tests.

## Versioned format

Version 3 is 12,572 bytes: a 28-byte header and 64 fixed 196-byte records. Each snapshot has 22 words, including context/publication/link/check result, separate global flag and mode index, and four qualified context words. Version 2's 7,452-byte journal and version 1's 5,916-byte journal remain readable by the offline inspector. Only complete records up to the header count are interpreted. Tokens remain monotonic across arms, distinct from sensor-frame IDs. Reentry, mismatched pairing and token exhaustion freeze collection; outstanding pairs block reading/rearming until their real outer return is accounted for.

```sh
python scripts/inspect_750d_trace.py stopped-log.BIN --summary
```

The short English summary describes event counts, RAW-enable observations and snapshot consistency. It explicitly states that no completed sensor frame is established. Omitting `--summary` produces detailed JSON.

## Reproduction on the PC

Use the existing pinned upstream QEMU-configured `build-pc-full` objects/libraries from [Windows build preparation](build-windows.md). All tool paths below are examples. No camera/SD path is accepted by these tools.

```sh
python scripts/test_750d_trace_arm.py \
  --toolchain /path/to/arm-toolchain/bin \
  --build-dir /private/750d-analysis/event-trace-build \
  --upstream-source /path/to/pinned/magiclantern

python scripts/build_750d_trace_core.py \
  --upstream-source /path/to/pinned/magiclantern \
  --build-dir /private/750d-analysis/event-trace-build \
  --make /path/to/mingw32-make.exe --tools-dir /path/to/tools \
  --toolchain /path/to/arm-toolchain/bin

python scripts/test_750d_trace_linked.py \
  --elf /private/750d-analysis/event-trace-build/magiclantern-trace.elf \
  --toolchain /path/to/arm-toolchain/bin \
  --output-root /private/750d-analysis/event-trace-build
```

The first tool executes original C under Unicorn's Cortex-R5 scalar ARMv7-R model, checks pair bounds/guards/filtering/errors, interrupt-mask restoration, partial/error/reentrant exports and independent decoding of actual ARM output. Version-1/2 compatibility and version-3 context identity are checked. Exact input reads cover matched, unsupported, unpublished, bad-link and changed-publication cases; reentry/bad-return controls take no extra snapshots. Scoped input-read instrumentation and a separate uninstrumented run of the same ELF both pass. A broad all-address Unicorn read hook altered an unrelated conditional-load test block during development, so it is not used as verification. The bare tests link toolchain libc for compiler-generated structure copies; the full core uses its existing baseline libraries. The hook patch passes `git apply --check --unidiff-zero`; private copies compile with its feature on/off, and the off object has no trace references.

The builder uses a print-only Make target with no build prerequisites, compiles with the baseline flags and warnings-as-errors, and links both a control and diagnostic core privately. It does not execute captured plan text as shell code or modify upstream source. It checks the staged patch, target revision, absence of RAW/VSYNC enablement and absence of new unresolved symbols. Six forced baseline unresolved library names and RWX segments are inherited from the existing research build; relinking is not camera boot validation. No autoexec binary or loader is emitted.

The third tool executes the actual linked menu callbacks **and patched state-object hook** on a compatible Cortex-A9 scalar model. It replaces only explicitly named external services and the original Canon transition with PC test doubles. It verifies before/original/after order, original arguments/results, recorded state changes, initialization that only registers menu entries, RAW-off/on observations and no native writes to monitored Canon RAM. Real PC files exercise existing-log preservation, partial-write failure/retry and create failure. The stopped file is independently decoded with exact event order and unused entries zeroed.

Linked cases also verify context argument forwarding, separate context/global changes, publication changes, wrong state-object links, null/unaligned contexts, mistaken global-block identity and an unmapped MMIO-range marker. Exact scoped context reads confirm that rejected contexts are not followed and a bad link admits no state-field reads. These marker cases are software guard tests, not observations of Canon behavior or a certification that every admitted address is safe on hardware.

These are tests of our diagnostic software. They do not execute a real Canon state transition, camera FIO implementation, rendered menu, DryOS boot, sensor or DMA. The linked ELF is loaded for bounded callback tests, not booted as a camera emulator.

Saved results: [ARM collector/export](evidence/750d-event-trace-arm.json), [complete core link](evidence/750d-event-trace-core.json), [linked callback/file flow](evidence/750d-event-trace-linked.json). Existing native firmware evidence remains unchanged.

A separate [non-QEMU review build](750d-native-diagnostic-review.md) now recompiles every core object with a restricted diagnostic profile and tests the same journal callbacks. It has its own control/build evidence, zero undefined symbols and firmware-data preflight. It is still a private core ELF, with loader and full boot review outstanding. The QEMU-configured evidence above is retained as a separate PC test variant.

## Remaining camera boundary

Runtime identity/address validation, a real-camera build and loader review, actual task/filesystem behavior and an explicitly authorized test procedure remain outstanding. Most importantly, event/address observations must be correlated with actual RAW transfer completion and a stable source interval. The diagnostic cannot close that gap by itself. The [first-frame readiness conditions](first-frame-readiness.md) and disabled Canon capture source remain in force.
