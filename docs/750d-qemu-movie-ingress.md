# Native movie update and resource-ready notification

December 5, 2026. PC-only. An explicitly owned virtual movie-mode reply plus
one owned system property now replaces the descriptor-derived movie default.
The original RscMgr subsequently clears its Startup dependency. **There is no
real RAW frame, full camera boot or successful native FIO write/readback.**

## What changed

The earlier [movie-source observation](750d-qemu-movie-source.md) traced the
unsupported scalar `0x51` into the estimator. A packet reaching ingress did not
update that value. The missing prerequisite is now qualified with a paired run:

| Control | Native system getter | Native movie consumer | Later observation |
| --- | --- | --- | --- |
| Property `0x02040003` absent | Returns `1`; failed outputs are not read | Original default, word 2 = `81` | Stops after original RscMgr copy |
| Owned four-byte zero present | Returns `0`, selects exactly the supplied zero | Native conversion produces word 2 = `2997` | RscMgr clears `0x20000`; Startup advances to callback index 3 |

Both runs use the same explicitly modified peer binary, input movie packet,
firmware records, startup/line fixtures and snapshot-backed FAT16 SD. The zero
control adds one field to the synthetic runtime package. It is **not recovered
camera configuration**, and these numbers are not measurements of camera frame
rate, available recording resolution or throughput.

## Original dispatch path

The owned reply is class 1, command `0x4E`, with 32 payload bytes. Its eight
big-endian words are `(0, 0, 2500, 0, 0, 1, 0, 0)`. The parser delivers it at
`FE445262`. The original property worker chooses the special movie path
`FE396552`; the previously watched generic decoder `FE17DBEC` is not the path
used for this packet.

The special path swaps the eight words in place, then calls the system getter
at `FE39678C` with property `0x02040003`. At return `FE396790`, the absent control
returns `1` and exits without publication. The observer deliberately does not
dereference failed getter outputs.

With the zero field present, original callback `FE134F65` is called at
`FE3967A2`. Its return is `1`; the owned words become
`(0, 0, 2997, 1, 0, 1, 0, 0)`. Native publication calls at `FE3967B0` and
`FE3967CE` then update property `0x80000039`. The same original registry payload
pointer reaches RscMgr at `FE106E62`, and its original memcpy at `FE106E74`
through `FE106E78` places those bytes in resource-object offset 424. The
observer validates packet bytes, native arguments, task identity, stack frame,
registry identity and copied hash. It never supplies a helper result, callback,
queue event or runtime movie payload through the debugger.

## Resource-ready boundary

In the zero run, the original RscMgr calls notifier `FE0DA032` with mask
`0x20000`. Its native return is zero. Task/frame-qualified reads show the pending
mask changing from `0x420000` to `0x400000`, clearing exactly that dependency.
The original resource callback is subsequently cleared.

Startup's dispatcher next-wait index advances to 3. The next observed stop is the assertion
entry `FE52FA48` for the SD input-pin check in `Startup.c`, line 1674. At that
point the pending mask is `0xC0004`. The debugger stops **before the assertion
body executes**; no GPIO value is forced. This replaces the old resource
readiness blocker in this declared synthetic environment. It does not establish
complete initialization, filesystem writes or RAW acquisition.

## Reproduction and isolation

The [peer patch](../experimental/qemu_750d_movie_peer.patch) adds only the owned
reply to the generic peer's initial exchange, gated by model 750D and
`QEMU_EOS_750D_MOVIE_FIXTURE=1`. It contains no camera capture or firmware bytes.
Its LF file SHA256 is
`1473024312d64fe2922c98f52eca7485fa6ee111f4e8d68e28cec40517f607fa`.

Use a separate disposable checkout of pinned QEMU source
`4b667a1d3c08ab7a55835d15ddbd884fa754946d`, apply that patch, and build using the
[existing Linux build instructions](750d-qemu-system.md#pc-environment). The
qualified modified executable SHA256 is
`e5fa6253bd31f78d7638dbdedb6962599811a47bf7297f83790651fec797a586`.
The [peer receipt](evidence/750d-qemu-movie-peer.json) verifies that the published
patch produces the same source as the build patch; only a trailing blank context
line was removed. Its LF endings are pinned for Windows checkouts.
It reports QEMU 4.2.1 with a dirty suffix because of the explicit source patch.
A different build must be reviewed and pinned separately; version text alone
is insufficient. The original baseline source, executable and object were
restored and verified after the separate experimental build.

Use the [storage experiment](750d-qemu-resource-readiness.md), selecting
`--storage-fixture zero`, that modified executable and a new output directory.
Append **one** of:

```sh
--movie-ingress absent
--movie-ingress zero
```

Do not combine this with `--movie-source`. The runner requires the populated
storage, zero-numbering and FAT16 choices, verifies the peer executable hash
before creating assets, and enables the peer fixture only for this option.
Other runs strip the inherited peer environment variable and retain their
previous behavior. The old baseline movie-source regression still reaches the
original estimator rejection.

Evidence: [absent control](evidence/750d-qemu-movie-ingress-absent.json),
[zero control and native resource notification](evidence/750d-qemu-movie-ingress-zero.json).
Both stop with QEMU alive, no observed UART assertion or CPU abort and an
unchanged SD backing image. The assertion-entry guard is not assertion-body
execution. Validation: 33 Python tests, 44 pre-launch guards, Python compilation,
patch applicability against clean pinned source and the previous baseline
regression.

A subsequent [SD input comparison](750d-qemu-sd-pin.md) qualifies the native read
and passes that function with an explicitly owned high virtual input. Its
containing Startup callback remains incomplete.
The owner camera and physical SD remain unused; RAW backend enablement remains
outside this experiment.
