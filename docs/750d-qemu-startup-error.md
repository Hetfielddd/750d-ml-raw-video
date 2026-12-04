# The first delayed startup abort is a missing package, not property 01000010

December 4, 2026. PC-only. This corrects an earlier inference from nearby UART
messages and traces the actual native error queue. No camera/SD access, Canon
instruction patch, forced callback result, calibration value or RAW enablement.

## Correction: the property lookup is optional at this caller

The original caller requests property `01000010` through `FE446D6A` and returns
to `FE0CE3B4`. Its first instruction branches over the field-processing block
when the lookup fails. The experiment observes result `1`, then single steps
that original branch to `FE0CE3E2`, matching the same task and stack.

Its absence therefore does not itself require a guessed replacement value to
pass this caller. The late startup error appears after this lookup but was
already scheduled earlier. UART message order alone did not establish causality.
Automatic restoration of persistent settings is still unproven.

## Actual native error chain

With the ordinary partial-ROM fixture, the RING constructor fails to select a
package at `FD100000` (type `02000000`, result `7`). The original path prepares
a delay argument of 1000 and callback `FE44656F` at `FE44660C`, then calls the
native timer registration function at `FE44A3BC`.

The observer captures the actual allocated node after its deadline, callback
and argument are stored. It follows that **same node and identity** through
the original dispatcher at `FE44A4C4`, checks its payload again, and observes
the actual call at `FE44A4D8`. The error callback then prepares event `80030002`
with a four-byte payload `00020003`, targeting the currently registered native
notification callback. Execution continues until the original UART reports
`ErrorSend (103, ABORT)`.

No timer deadline is supplied and no callback is called by the host. The native
timer token is twice its node's identity counter; the first token may be zero.
Queue timing/IRQ counts remain emulator-dependent and are not hardware timing
or sensor-frame notifications.

## Paired control: a deliberately empty RING package

The second run differs only by 24 owned test bytes in the known ROM gap at
`FD100000`. They encode a package wrapper, type `02000000`, and empty terminators:

```text
FFFF, 18, 02000000, 0C, 00FF0000, 1F000000  (hex, 32-bit little-endian words)
```

This is an explicitly artificial **empty package**, containing no calibration
values. The runner verifies the entire span is outside every known update
record before inserting it. It does not modify original code or identified
factory data, and it must never be represented as a valid camera ROM image.

| Run | RING result | First registered delayed error |
| --- | --- | --- |
| [Absent RING](evidence/750d-qemu-error-ring-absent.json) | Native selection fails with `7` | RING, type `02000000`, source `FD100000` |
| [Empty RING control](evidence/750d-qemu-error-ring-empty.json) | Native selection returns `FD100000`; constructor returns `0` | RASEN, type `04000000`, source `FD180000` |

Both runs independently observe the optional-property skip and trace their
actual registered timer node through notification and abort. The empty-package
case changes which missing source triggers the first error; it does not repair
calibration or make camera startup succeed. In particular, native constructor
acceptance of an empty container is not proof that downstream consumers have
the values they need.

## Reproduction and acceptance boundary

Use the unmodified QEMU binary and five-region startup prelude:

```sh
python3 /path/to/repo/scripts/probe_750d_qemu_entry.py \
  --records /path/to/private/firmware-records.bin \
  --qemu /home/eduard/750d-qemu-lab/build/arm-softmmu/qemu-system-arm \
  --output /home/eduard/750d-qemu-lab/new-error-absent \
  --mode error-chain --ring-fixture absent \
  --mpu-fixture /path/to/private/startup-map-fixture.bin
```

Repeat with `--ring-fixture empty` and a new output directory. No SIO alignment
patch is needed for this comparison: both runs retain the same zero-filled
serial backing and explicitly observe the failed optional lookup. The short-read
framing result remains a separate [experiment](750d-qemu-serial-alignment.md).

The [observer](../scripts/observe_750d_qemu_startup_error.py) qualifies task/SP
at synchronous stops and uses the timer-node pointer, identity counter,
deadline, callback and argument for the asynchronous transition. Stop-count,
socket, CPU and log limits still apply. `passed=true` means the expected failure
chain was proved, **not a successful boot or RAW recording**.

Next useful target: determine which missing package fields later startup
actually requires, using declared virtual data or correctly sourced originals.
Do not fill optional fields merely because their warnings appear before an
abort, and do not treat empty calibration containers as camera-equivalent data.

A read-only structural scan of the known factory record also finds candidate
counterpart IDs for some later missing fields (`00060022`, `00060023`,
`0006000A..0006000C`, `00010000`, `00010002`). Matching numeric suffixes alone
does not establish equivalent semantics across property namespaces. Their
consumers and expected sizes must be checked before constructing a virtual
default-data fixture; no values from that scan were injected in these runs.

A subsequent [declared virtual-package experiment](750d-qemu-factory-fixture.md)
qualifies seven native reads and two first-word consumer stores. Its namespace
remapping remains artificial and does not establish camera calibration.
