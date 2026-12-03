# Cached-buffer dump: allocation requests and native byte counts

Reviewed December 3, 2026. PC-only bounded original-code execution. No allocator, formatter, filesystem, image buffer or physical device is executed/accessed.

The previously untested internal-mode-16 branch of [Canon's RAW dump command](750d-raw-dump.md) uses two pointers stored at RAW state `0x2AF78 +20/+24`. The corresponding setup function is labelled by a `SaveFECraw Ready` diagnostic. The names do not establish that these pointers contain completed sensor images, or identify their image dimensions/packing.

## Native size comparison

Two separately entered setup slices (`0xFE308F14..0xFE308F20` and `0xFE308F3E..0xFE308F4C`) each reach allocator-request entry `0xFE3F827A` with **438,256 bytes** (`0x6AFF0`), callback `0xFE308EDB`, a message pointer and tag `0xA5`. Execution stops before either allocator call. The second slice consumes an explicitly supplied first-allocation output and publishes it at RAW state +20; successful allocation, semaphore creation/waits and the entire setup function are not claimed.

Original depth selection and mode-16 dispatch produce these file-helper arguments:

| Requested depth | Native selected depth | Requested dump bytes per pointer | Excess over each allocation request |
| --- | --- | --- | --- |
| 14 | 14 | 438,256 | 0 |
| 16 | 16 | 500,864 | 62,608 |
| 17 | 14 | 438,256 | 0 |

The count is derived by original instructions from constant `0x3D240 * selected_depth >> 3`. The pointers come from the two RAW-state fields; the ordinary `0x26BEC` source marker is not substituted for them in this mode. Zero second-pointer controls still reach the file-helper boundary with that nonzero byte count.

The size discrepancy is against the **allocation request**, not a measured live heap capacity. Allocator rounding, later reallocation/rebinding and mode-specific state admission have not been established. This is not a demonstrated camera overread or a claim that Canon's live mode reaches the supplied combination. It is sufficient reason not to adopt this 16-bit branch as a bounded first-frame reader without resolving those details. The matching 14-bit size does not prove that any image has been produced.

## Why the existing dump command does not close first-frame readiness

Static review of the ordinary file helper `0xFE308F9C`, cross-checked against the pinned 750D FIO stubs, finds formatting into `B:/...`, remove-existing, create, write, close and flush. Its scalar body does not check the write byte count before its zero return. These filesystem calls are not executed by this experiment. The helper is not a qualified capture/copy operation, and its zero return cannot by itself certify a complete saved image.

The cached dump slices likewise do not execute an image producer, RAW transfer completion, or a buffer-freeze/lease operation. The allocator setup's semaphore is used around asynchronous memory requests; its existence is not evidence that a sensor frame has completed. The identity and timing of writes into these two buffers remain unresolved.

For a future one-image attempt, retain the existing full-width 14-bit starting scope and use an independently checked source length and output writer. The project still needs a real observation associating RAW submission, completion and that exact readable source. Calling the debug command directly would leave those requirements open.

## Reproduction and limits

```sh
python scripts/probe_750d_cached_dump.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin
```

[Derived evidence](evidence/750d-cached-dump.json) records two native allocation requests and six mode/depth/source controls. The aggregate verifier discovers the probe, checks exact output and rejects wrong-length/wrong-hash records before Unicorn import. Previous dump/property evidence remains unchanged.

Original code is read/execute; supplied RAW state, mode, message and stack are read/write without execute permission. Source-pointer markers remain unmapped. Exact execution/read/write guards and 128-instruction / 0.5-second limits apply to each segment. Formatter and first file-helper calls are explicit omitted boundaries; their following original slices do not consume supplied success results. No filename or image file is generated. The scalar Cortex-A9 model is not a DIGIC camera emulator. Camera source bindings remain disabled.
