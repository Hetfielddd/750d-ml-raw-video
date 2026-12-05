# Native SD input boundary in the 750D QEMU experiment

December 5, 2026. PC-only. The original SD input check can now return through
its normal path under an explicit virtual input. Full Startup, native FIO
write/readback and a real RAW frame remain unverified.

## Exact source of the old stop

After the [movie update and resource-ready notification](750d-qemu-movie-ingress.md),
Startup calls the pin-check function at `FE0CF88E`. Its reader `FE506A2C` loads
`D20B0234` and selects bit 16. The original polling loop reads up to 20,000 times.
If the input stays low, the code reaches two final reads and the assertion entry
for `Startup.c`, line 1674.

The observer records the result immediately after the **guest's original LDR**
at `FE506A2E`, then follows the original helper return. It does not issue a
debugger MMIO read or replace a return register. A preliminary run with the
unchanged movie-peer executable qualified zero loads at both final read sites.
The pinned QEMU DIGIC 6 handler has no dedicated case for `D20B0234`, so that
register falls through to its initial zero result.

## Paired owned-input experiment

A separate [QEMU patch](../experimental/qemu_750d_sd_pin.patch) supplies a declared
low/high input for reads of this one register, only on model 750D and only when
`QEMU_EOS_750D_SD_PIN_FIXTURE` is explicitly selected. It leaves firmware
instructions, helper returns, notifications and queues untouched. This is an
owned test input, **not recovered 750D electrical behavior**.

| Input | Native register load | Native helper result | Original path |
| --- | --- | --- | --- |
| Low | `0` | `0` | Poll counter reaches 20,000; both final reads remain low; stops at the assertion entry before its body |
| High | `0x10000` | `1` | First poll satisfies the test; original function returns to `FE0CEF9E` in Startup |

The high run also checks the native pass branch at `FE0CF8B4`, the original
function epilogue and its caller stack. The returned register is recorded as
uninterpreted; it is not presented as a status code. Both controls retain the
cleared RscMgr callback. The dispatcher's **next-wait index** is 3 and the pending
mask is `0xC0004`. That index does not mean the containing Startup callback has
completed. The older movie report's `callback_index` label was corrected to
`dispatcher_next_wait_index` to reflect this distinction.

The containing callback still has work after the pin function. A private
continuation observed a suspended Startup task while waiting for further service
work; that timeout does not establish a completed callback, full boot or a new
qualified service failure. The published high-input acceptance stops at the
verified pin-function return. Next: trace the subsequent native service command
and its worker/response without supplying a completion event.

## Comparison with other models

The same pinned DIGIC 6 handler already has explicit pin/switch responses for
other models, including `D20B053C` (commented as an M3 boot-SD switch, with tentative
write-protect meaning) and `D20B0400` (80D card presence). These are different
addresses and purposes. They show the emulator's existing pattern of modeling
individual inputs; they do not establish the right 750D physical state. The
750D address and selected bit above come from its own observed native reads.

## Reproduction and validation

Build a separate disposable copy of pinned QEMU source
`4b667a1d3c08ab7a55835d15ddbd884fa754946d`, applying both the
[movie peer patch](../experimental/qemu_750d_movie_peer.patch) and the new
[SD input patch](../experimental/qemu_750d_sd_pin.patch), using the
[existing Linux build instructions](750d-qemu-system.md#pc-environment).
The qualified combined executable SHA256 is
`d60613a4aa24eb2835e884519c2aecb0aa803a200da2770db957438b27384681`.
The [build receipt](evidence/750d-qemu-sd-pin-peer.json) records both patch hashes
and verification that the original source, objects and baseline executable were
restored. A different build needs separate identity qualification.

Use the existing populated-storage movie command with `--movie-ingress zero`,
the combined executable and a new output directory. Append one of:

```sh
--sd-pin-fixture low
--sd-pin-fixture high
```

Other choices or a different peer binary are rejected before asset creation.
Without this option the old movie-only executable and its old SD assertion
boundary are retained. The runner removes inherited SD input environment values
and enables this input only through the explicit option. Patch LF endings are
pinned on Windows.

Evidence: [low control](evidence/750d-qemu-sd-pin-low.json),
[high control](evidence/750d-qemu-sd-pin-high.json). Both use identical combined
peer/firmware/ROM/property/startup/line/SD inputs, changing only the virtual pin
selection. Both stop with QEMU alive, no observed UART assertion body or CPU
abort and unchanged SD backing images. The low assertion-entry guard is not
assertion-body execution. The previous movie-only regression also passes.
Validation: 33 Python tests, 48 pre-launch guards, Python compilation, patch
applicability and baseline source/object/binary restoration checks.

No owner-camera operation, physical card access, camera configuration recovery,
full firmware boot, FIO write/readback, real image or RAW recording is claimed.
