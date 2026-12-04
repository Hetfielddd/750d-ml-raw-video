# Native QEMU property startup: readable factory data and missing sources

December 4, 2026. This extends the [startup-map experiment](750d-qemu-startup-map.md)
with observations of original property-source selection. Camera/SD access,
deployment, ML execution and RAW acquisition remain absent. Synthetic startup
state and missing original boot assets remain explicit.

## What is now distinguished

Previously the UART log only established a missing-ComboPackages error.
The new `properties` mode identifies the actual sources used by the native
startup. The [report](evidence/750d-qemu-property-sources.json) records eight
original getter calls, not manually invoked package routines:

| Source/type | Observed native behavior |
| --- | --- |
| ROM `FD100000`, first registered type `02000000` (RING in the UART log) | Both selector `FFFF` and selector zero return `7`. Each scans 32 candidate headers, spaced `2000`; all loaded words are `FFFFFFFF`. |
| ROM `FDCC0000`, type zero | Selector `FFFF` returns the actual original-record address `FDCC0000`, from a native header load of `0000FFFF`. |
| Serial-flash offset `20000`, type `01000000` | Actual 36-byte reads complete with transport result zero and zero-filled data. Selector `FFFF` returns `7`; selector zero returns slot address `20000`; a later search returns `7`. Selecting an address does not validate its property payload. |
| ROM `FD180000`, first registered type `04000000` (RASEN in the UART log) | Selector `FFFF` returns `7` after headers at `FD180000`, `FD1C0000` and `FD200000`, all `FFFFFFFF`. |

The original factory-data source therefore **is readable in connected startup**.
It is the same identified update record used by the earlier
[bounded property getter experiment](750d-raw-dump.md). Here the host does not
create the property registry or register that source: native startup constructs
the descriptor and selects the original package itself. This does not establish
that every factory property is consumed correctly, nor that RAW is configured.

All observed RING/RASEN header addresses lie in the ROM gap between the known
main-code record's file end and record 07. They contain the explicit `FF` fill
from our partial-ROM fixture. The known addressed update records do not supply
those headers. The persistent-property read uses the separate synthetic serial
flash, whose current contents are zeros. These are distinct missing inputs;
fixing ROM mapping alone cannot supply genuine persistent settings.

The report does not assert that no other encoded update record could contain
related information, or that an arbitrary replacement package is valid. The
remaining task is to determine the exact package schema, source initialization
and fallback behavior, without disguising fabricated data as a camera dump.

## How tasks and returns are kept separate

The [observer](../scripts/observe_750d_qemu_properties.py) stops at original
`FE446108`, captures the native descriptor and current-task pointer at `44F4`,
then observes original reads and the real caller return. It never sets PC to a
property function and never changes its result or registry.

The native function reserves 88 bytes after entry. Direct-header observations
at `FE446268` are admitted only for the captured task and that exact frame;
the original loaded word is checked against source memory. Its caller-return
breakpoint requires the original task and restored entry SP. Serial-flash
reader entry/return observations use the same checks and require the original
36-byte read size.

Other-task/frame hits are counted and executed normally. The observer single
steps the stopped instruction before rearming a read breakpoint, preventing
repeated observations of an instruction that has not advanced. Candidate
addresses must fit the native descriptor's window and stride. Each scan has a
256-stop bound; unrelated-task waits have a 64-stop bound. Existing socket,
CPU and log limits still apply.

This qualification matters: an initial private exploration mixed a ROM getter
from one task with a serial-flash read in another and had a mismatched return
stack. That exploration is excluded from the committed evidence. Another early
trial rearmed the same read breakpoint without stepping; repeated samples from
that trial are also excluded. The final observer explicitly prevents both errors.

## Limits and next step

All eight accepted returns match their captured task and stack. The new
observation stops after finding the required source/result combinations and
then retains the original UART failure boundary. `passed=true` qualifies these
observations, **not a successful camera boot**. ROM holes, serial flash, virtual
card and initial MPU state remain artificial. No capture-init bypass was used.

Reproduce using the existing Linux entry runner with `--mode properties` and
the five-region startup prelude. Inputs, private output directory rules and
build commands are unchanged from the startup-map experiment.

Next: inspect native persistent-package initialization and fallback from the
valid factory source. Any synthetic persistent-storage model must declare its
schema and assumptions; an empty memory file must not silently represent valid
camera settings or calibration.
