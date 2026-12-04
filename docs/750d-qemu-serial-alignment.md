# Nonzero serial data exposes a QEMU receive-alignment mismatch

December 4, 2026. PC-only. An opt-in emulator experiment now makes the original
750D short serial-flash reader return the exact supplied nonzero bytes. Canon
firmware is not patched. This is not a camera-storage image or RAW implementation.

## Why the earlier zero-filled test was insufficient

The [property-source observations](750d-qemu-property-sources.md) established
that the native reader returned zero-filled headers with transport result zero.
Zeros cannot detect bit alignment errors. A nonzero input exposed a consistent
four-bit displacement between the supplied backing-file bytes and the original
reader's output.

Original native code at `FE32AE3C` selects its mode-1 short-read path. It obtains
bytes using SPI READ (`03`) and the SIO receive mode `00A00408`, then joins adjacent
received nibbles in its own loop at `FE32B042..FE32B054`. The existing emulator
returns ordinary byte-aligned data at that SIO register. The original software's
join consequently shifts the backing-file pattern by four bits.

This path does **not** use QEMU's separate `sfio_do_transfer()` nibble conversion.
An initial source inspection considered that DMA helper; it is not the source
of the observed short-header transfer. No DMA code was changed.

## Controlled byte-fidelity result

The new `serial-read` experiment prepares 64 owned pattern bytes at offset
`20000` in otherwise zero-filled private serial flash. The original startup
requests 36 bytes there. The observer captures the actual API entry/return,
qualifies the native task and restored stack, and compares every returned byte.
It stops **before property parsing resumes**. The pattern is intentionally not
a valid package, factory data, calibration or camera configuration.

| Executable / switch | Native result | Data |
| --- | --- | --- |
| [Unmodified QEMU](evidence/750d-qemu-serial-read-baseline.json) | `0` | Four-bit displacement; mismatch |
| [Experimental QEMU, switch off](evidence/750d-qemu-serial-read-off.json) | `0` | Identical displacement; mismatch |
| [Same experimental QEMU, switch on](evidence/750d-qemu-serial-read-on.json) | `0` | All 36 bytes match exactly |

All three runs have the same serial-flash image hash, firmware identity, startup
fixture and pattern. The original destination buffer and function result are
not written by the host. `passed=true` for an off control means its expected
mismatch was reproduced; it does not mean that reader data was correct.

## Scope of the emulator change

The [patch](../experimental/qemu_750d_sio_alignment.patch) adds receive framing
only when all of these conditions hold:

- The explicit environment variable `QEMU_EOS_750D_SIO_ALIGNMENT` is `1`.
- The model is 750D.
- The serial device is in READ state `03` and SIO mode `00A00408`.

The backing storage remains unchanged. The emulated receive stream carries
the previous low nibble and current high nibble, allowing the original Canon
join to recover the original bytes. Other states/models and the switch-off
path retain the old behavior. This is a narrow compatibility experiment based
on observed native software behavior; it is not independently validated SIO
hardware timing or a complete serial-flash implementation.

The [build record](evidence/750d-qemu-sio-build.json) ties the original QEMU
revision, one-file patch, source hashes and experimental executable together.
The original executable was preserved byte-for-byte. The private upstream
source was restored afterward and the published patch passes `git apply --check`.
The experimental binary's `-dirty` suffix reflects the declared source change.

## Reproduction

In a separate private QEMU source/build copy at the pinned revision:

```sh
git apply /path/to/repo/experimental/qemu_750d_sio_alignment.patch
make -j4 SHELL=/bin/bash
```

Use the earlier five-region prelude and a new short private output directory:

```sh
python3 /path/to/repo/scripts/probe_750d_qemu_entry.py \
  --records /path/to/private/firmware-records.bin \
  --qemu /path/to/experimental/qemu-system-arm \
  --output /home/eduard/750d-qemu-lab/new-serial-on \
  --mode serial-read --sio-alignment on \
  --mpu-fixture /path/to/private/startup-map-fixture.bin
```

Repeat with `--sio-alignment off` and another new directory. The unmodified
binary supplies the third, switch-off control. The entry runner clears an
inherited alignment environment setting in all baseline modes; this experiment
must be explicitly selected. Existing identity/path/resource bounds apply.

## What this does not solve

Correctly transporting bytes does not provide the missing property values.
A private, explicitly synthetic minimal package trial reached a missing
`01000010` property after its bytes were read correctly; it was not accepted
as valid camera settings and is not part of the released test fixture.
The [subsequent error-chain trace](750d-qemu-startup-error.md) shows that the
`01000010` lookup is optional at its observed caller; it is not the cause of
the first delayed abort. Automatic restoration of persistent settings from
factory data remains unproven.

Long reads, serial writes/erase, other SIO modes, physical calibration data,
normal reset boot, GUI/ML startup and RAW capture remain outside this result.
Further work must distinguish blocking package data from optional properties
and examine the actual initialization/fallback path using the byte-checked reader.
