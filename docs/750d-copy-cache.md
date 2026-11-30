# Copy cache operands, threshold and descriptor block

Four PC scenarios now follow original copy wrapper `0xFE133EB2` through its native class-8 cache-dispatch path and descriptor preparation. Every cache-maintenance MCR is stopped before execution, its prepared operand is checked, and only the following scalar instructions resume. The experiment does not execute or emulate cache maintenance, and it stops before the copy-controller start.

This extends the earlier [entry/cache-dispatch investigation](750d-copy-entry.md), which stopped at helper entry, and the [copy synchronization replay](750d-copy-sync.md), which used artificial class 4. The original reports remain unchanged. The new mode still supplies its memory classification: it does not resolve the primary CPU's inherited/live MPU map or establish a completed RAW frame.

## Native source, destination and descriptor order

The actual wrapper and list core supply three cache requests in this order:

1. Source pointer and requested byte count, operation 0.
2. Destination pointer and requested byte count, operation 1.
3. The native aligned stack descriptor-block pointer and **256 bytes**, operation 0.

With the supplied class-8 record, operation 0 selects `0xFE555B36`; operation 1 selects `0xFE555B84`. The class itself is artificial, as in the earlier experiments; the native decoder separately maps access word `0x121` to class 8. No claim is made that this is the camera's active classification for either marker address.

The descriptor cache request is larger than one descriptor's 24-byte structure. Original list core `0xFE133D92` reserves stack workspace, aligns the descriptor base down to 32 bytes after adding a padding offset, and uses fixed byte count 256 at `0xFE133E66`. The first descriptor is populated natively; the cache request covers the descriptor block rather than only that populated structure. The replay checks the actual pointer is aligned and the entire 256-byte span lies in the native stack workspace.

## Address-range and set/way branches

For requests **below `0x4000` bytes**, the helpers compute an end address, round the starting operand down by clearing its low five bits, and advance operands by 32 until the next operand reaches the end. The observed command encodings are source clean by MVA and destination clean/invalidate by MVA.

For requests **at least `0x4000` bytes**, the original helpers discard the supplied address for operand generation. They enumerate four way selectors (`0`, `0x40000000`, `0x80000000`, `0xC0000000`) and 128 set-offset operands per selector (`0` through `0xFE0`, step 32). Each helper prepares exactly 512 set/way commands. This is a firmware loop result, not a measurement of installed cache capacity or real execution time.

The CP15 operation meanings were cross-checked against the cache-operation encodings in the official [Cortex-R4/R4F TRM](https://documentation-service.arm.com/static/5e8e1efa88295d1e18d36cd8): `c7,c10,1` is clean by MVA, `c7,c10,2` clean by set/way, `c7,c14,1` clean/invalidate by MVA and `c7,c14,2` clean/invalidate by set/way. The reference defines the operations; their effects on this camera are not simulated by the probe.

| Scenario | Payload bytes | Source commands | Destination commands | Descriptor commands |
| --- | --- | --- | --- | --- |
| Just below threshold, aligned markers | 16,383 | 512 MVA | 512 MVA | 8 MVA |
| At threshold, aligned markers | 16,384 | 512 set/way | 512 set/way | 8 MVA |
| Synthetic frame-sized request, incoming IRQ/FIQ bits set | 4,194,304 | 512 set/way | 512 set/way | 8 MVA |
| Unaligned markers ending in `0x1F` | 2 | 2 MVA | 2 MVA | 8 MVA |

The last case shows that maintenance operands can cover bytes outside the requested payload: both adjacent 32-byte ranges are selected for a two-byte boundary-crossing request. It does not establish hardware acceptance of unaligned DMA requests or override the recorder's geometry/alignment contract. The 4 MiB request is synthetic and does not specify a supported RAW recording resolution.

## Interrupt-mask observation and emulator limit

The destination set/way branch contains native `MRS`, `CPSID if` and final `MSR CPSR_fsxc`. The replay checks that the IRQ-mask bit is set during its prepared set/way commands and that incoming mask bits are restored before reaching submission. The source set/way and small-range branches do not add that explicit masking sequence.

Unicorn's compatible Cortex-A9 model did not set the FIQ bit from zero during this `CPSID if` sequence in the tested setup, although the original instruction requests both masks. The evidence records the observed IRQ/FIQ bits rather than asserting Cortex-R4 FIQ behavior. The already-masked scenario also checks restoration of its incoming bits. No result here validates real interrupt latency, target FIQ control or the atomicity of cache maintenance.

## Reproduction, cuts and remaining requirements

```sh
python scripts/probe_750d_copy_sync.py /private/750d-analysis/record-06.bin --cache-operands
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
```

[Derived evidence](evidence/750d-copy-cache.json) records every native request's pointer, byte count, operation, command count, first/last operand, digest of the complete operand sequence and observed mask bits. All operands are checked in exact order before those summaries are produced. The verifier replays this mode, rejects unidentified main records and rejects selecting it together with the distinct context-lifecycle mode.

There are explicit cuts at `0xFE555B46`, `0xFE555B68`, `0xFE555B94` and `0xFE555BBC`. Each is an unexecuted four-byte MCR. The probe neither installs a CP15/cache model nor supplies a successful function return; it enters the next instruction with the scalar registers unchanged, then lets original loops, mask restoration and saved-register returns execute. Native `DSB` executes without modeling an interconnect or cache state. Any physical read except the copy controller's single supplied admission word is rejected. Source/destination markers are unmapped.

Each scenario reaches `0xFE133B88` with the channel lock acquired, completion count zero, original source/destination/count propagated to the controller payload and controller start word still zero. Controller start, DMA, completion and public-wrapper return remain unexecuted. Kernel objects, channel availability and controller status are fixtures; channel 0 is not certified exclusive.

Code/kernel mappings are read-only executable; supplied data and stacks are non-executable with execution/write guards. Each scalar segment is bounded to 2,048 instructions and 0.5 seconds, and each request has at most 1,536 CP15 observation boundaries. Firmware bytes and private disassembly remain outside the repository. No camera or SD access occurs.

The native software order and operand coverage are now qualified for the supplied class-8 path. Live primary MPU attributes, later map changes, cache visibility after sensor writes, conflicting writers and source-buffer lifetime are still unverified. The peer's startup MPU map cannot be substituted for the primary map. Camera bindings remain disabled, and milestones 4 and 5 remain partial.
