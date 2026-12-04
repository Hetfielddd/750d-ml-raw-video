# Native property reads from declared virtual packages

December 4, 2026. PC-only, using the baseline QEMU binary and the five-region
startup prelude. No camera or SD access. No Canon instructions or getter outputs
are patched. This experiment qualifies packet encoding and native data flow;
it does not recover missing camera calibration or complete startup.

## Result

The original startup calls the original getter at `FE446D6A`. With three empty
test packages, all seven selected lookups return `1`. With two populated test
packages and an empty LENS package, all seven return `0` with exact fixture
payloads. Each return matches its calling task and stack. The host never writes
the getter's output pointer, size or return register.

The two accepted reports contain only metadata, offsets, lengths and hashes:

- [Empty control](evidence/750d-qemu-factory-read-empty.json)
- [Factory-remapping experiment](evidence/750d-qemu-factory-read-remap.json)

Both pass the earlier relocation, BSS clear, native kernel and native memory-map
checks. `passed=true` means this bounded observation succeeded, not camera boot.

## What is artificial

The source is the identity-checked original factory record 3, already selected
by [native startup](750d-qemu-property-sources.md). The experiment copies these
selected payloads into **different property namespaces**:

| Factory source ID | Virtual target ID | Bytes |
| --- | --- | --- |
| `0006000A` | `0206000A` | 32 |
| `0006000B` | `0206000B` | 4 |
| `0006000C` | `0206000C` | 4 |
| `00060022` | `02060022` | 4 |
| `00060023` | `02060023` | 4 |
| `00010000` | `04010000` | 1476 |
| `00010002` | `04010002` | 1416 |

**Matching suffixes do not prove equivalent meanings.** These are explicit test
inputs, not replacements approved for a physical camera. Original factory data
is unchanged. The owned wrappers occupy known update-record gaps at `FD100000`
(RING), `FD180000` (RASEN), and `FD2E0000` (empty LENS). The runner checks gap
containment and FF contents before insertion, and records each packet's size and
hash. All generated firmware-derived bytes remain private, outside the repo.
Serial flash remains zero-filled; the optional SIO experiment is disabled.

## Encoding and actual consumers

The native parser masks a requested property's group with `00FF0000`, but
compares each leaf entry with the **complete requested ID**. A preliminary
private packet with only the low 16 bits in its leaf ID failed lookup. Correcting
that wrapper format made the original getter return the supplied values.

The RASEN callers at `FE15C83A` and `FE15C858` immediately consume the first
four bytes of their returned blobs. The observer follows the original loads and
stores through `FE15C848` and `FE15C864`, then checks the actual RAM destinations
derived from the guest register. Both first-word stores match. This proves data
flow, not that the rest of either factory blob represents the requested runtime
field. These callers do not validate the getter status before dereferencing its
output; merely suppressing missing-property messages would be insufficient.

Failed getter outputs are undefined. The empty-control observer never reads
their pointer or length. It still lets the original firmware continue between
observations; any downstream behavior remains emulator-specific.

## Reproduction

```sh
python3 /path/to/repo/scripts/probe_750d_qemu_entry.py \
  --records /path/to/private/firmware-records.bin \
  --qemu /home/eduard/750d-qemu-lab/build/arm-softmmu/qemu-system-arm \
  --output /home/eduard/750d-qemu-lab/new-factory-remap \
  --mode factory-read --property-fixture factory-remap \
  --mpu-fixture /path/to/private/startup-map-fixture.bin
```

Repeat with `--property-fixture empty` and a new output directory. The runner
rejects property flags in other modes, the older MPU fixture, conflicting SIO
or RING flags, changed input identities, and existing/repository output paths.

## Remaining boundary

The accepted observer stops after the seven qualified returns. A separate
private continuation still did not reach capture preparation `FE0CF88E` within
the bounded run. Other fields, persistent settings and LENS_DATA2 remain absent;
hardware waits and complete startup remain unresolved. No GUI, Magic Lantern
execution, sensor frame or RAW recording is established. The next step is to
qualify the remaining consumers and the actual startup wait, retaining explicit
fixture provenance rather than treating namespace remapping as genuine data.
