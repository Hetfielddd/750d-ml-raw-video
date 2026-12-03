# Primary pool selection, retirement and EVF branch admission

Reviewed December 3, 2026. Bounded execution of original Canon 750D 1.1.0 code on the PC. No camera, SD card, pixel memory or physical device access.

The earlier [address-publication replay](750d-selected-writer.md#native-poolring-addresses-through-evf-publication) used one supplied entry for each of pools 2 and 3. This experiment executes the getter's search and failure paths, its companion retirement function, and the actual EVF instructions deciding between current-pointer and advance-before-get paths. These are software-state findings, not a sensor-completion protocol.

## The primary pool is different from the secondary ring

Native getter `0xFE2CEDBC` uses a manager from table `0x6B4E4`. Each manager has an entry table at +8, an ordering list at +12, count at +16 and current index at +20. An entry contains an address and a numeric status. Names such as "complete", "owned by DMA" or "leased to recorder" are deliberately not assigned to those numbers.

- Current status 2, 3 or 4 starts a forward search, including wraparound. The first status zero or at least 5 is selected. A status-1 entry elsewhere is skipped by that search.
- Other tested current statuses (0, 1, 5, 6 and `0xFFFFFFFF`) select the current entry directly.
- Successful selection changes the chosen status to 1 and returns its address. Repeated getters can return the same current status-1 entry; this is not an exclusive acquisition API.
- Exhausting the search returns zero and preserves the manager and entries. Getter failure is not an image address.

Complete retirement function `0xFE2CEEC0` accepts current status 1 or 4. It sets that status to 5, calls original ordering helper `0xFE2CEC10` to move the retired slot to the list's end, stores the old **index** at manager +28, and advances +20 with count-based wraparound. Tested statuses 0, 2, 3 and 5 return 1 without modifying the manager or entries. It does not inspect whether the next entry is available before advancing.

Six repeated getter/getter/retirement rounds demonstrate reuse after four slots under supplied state, without invoking any sensor or DMA completion path. This is a software rotation result, not evidence that the real firmware retires camera buffers prematurely.

The [secondary ring](750d-secondary-ring.md) instead advances without reading its slot bookkeeping words, and its +28 stores an **address**, not an index. Equal offsets in these two managers do not have equal meanings.

## Actual EVF branch decision

Original `evfSetParamInterrupt` instructions starting at `0xFE2B911A` inspect owner +52 and +80. Supplied +80 nonzero selects the tested pool-2/pool-3 branch:

| Supplied owner +52 | Native call order before the address packet is retained |
| --- | --- |
| Zero | Get pool 2, get pool 3, get current secondary-ring pointer |
| Nonzero (tested 1 and 4) | Retire pool 2, get pool 2, retire pool 3, get pool 3, advance secondary ring, get secondary-ring pointer |

With owner +80 zero and +84 zero, execution reaches an alternate packet helper before any of these pool/ring calls. It stops before that helper; other pool branches are not executed. The owner flags are explicit fixtures. Their earlier initialization, live values and meaning in a complete camera event are not established here.

The advancing caller does not branch on the retirement return value. Under supplied exhausted statuses `[2,3,4,1]`, both retirements fail, both getters return zero, but the secondary ring still advances. With `[2,3,0,4]`, failed retirement is followed by a successful search for primary slot 2 while the secondary ring advances to slot 1. A normal control and a wrap control retain the expected current/next addresses.

The complete original publisher `0xFE309F14` is then entered separately with the actual retained packet. It propagates pool-3 output to configuration +104, pool-2 output to +108, and secondary-ring output to +112. Exhausted cases publish zero primary fields and a nonzero secondary field. These tests do not establish whether the full camera mode permits those supplied states or what later validation/recovery does.

Consequently, one secondary-ring step does not identify one successful primary-pool selection, and a nonzero secondary address does not establish a valid primary source. Numeric slot matching across these distinct managers cannot qualify a completed frame.

## Reproduction and limits

```sh
python scripts/probe_750d_primary_pool.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin
```

[Derived evidence](evidence/750d-primary-pool.json) covers nine selection cases, twelve retirement cases, six repeated reuse rounds and ten EVF admission controls. The aggregate verifier discovers this probe, compares its exact report and rejects wrong-length/wrong-hash records before Unicorn import. Existing evidence reports remain unchanged.

The identified firmware is read/execute; explicit manager/entry/order/ring/owner/packet state and stack are read/write without execute permission. Image-pointer markers remain unmapped. Execution, reads and writes are guarded; each native segment has a 512-instruction / 0.5-second bound, with at most twelve reviewed logger cuts per call. Original logger bodies are omitted at checked continuations without supplying successful native call returns. The scalar Cortex-A9 model is not a complete DIGIC camera emulator.

No allocator, complete EVF handler, physical timing, sensor transfer, hardware completion, cache visibility or stable image lease is validated. The final publisher is a separate caller cut, not continuous execution of the omitted middle/later EVF handler. Camera source bindings remain disabled and roadmap milestones 4 and 5 remain partial.

## Consequence for the first-frame diagnostic

The pinned [MLV Lite donor callback](https://github.com/reticulatedpines/magiclantern_simplified/blob/142472e95054d73640f50789ac0fd66325499d82/modules/raw_video/mlv_lite/mlv_lite.c#L2952) redirects the upcoming capture to one of ML's two full-size buffers and processes the opposite buffer. That is a recorder-controlled double-buffer scheme. The Canon pools tested here have a supplied count, searchable statuses and a separate secondary ring; they cannot simply replace those two donor buffers by matching numerical indices. No donor pointer or channel is imported into this probe.

Correlate each manager's successful selection, actual address and status history independently. Do not derive the image source or reuse interval solely from the secondary index, event count or a getter's status-1 result. The remaining task is to connect actual RAW submission/completion to its exact source and subsequent reuse; this experiment resolves another part of software buffer selection, not that physical completion boundary.

The subsequent [EVF owner-field replay](750d-evf-owner-flags.md) derives context +80/+84/+88 from the original selected mode and executes native context-state writes before the same admission prefix. It also distinguishes the allocated handler context from the global block at `0x26B94`; their separate +52 fields must not be conflated. The supplied context in the experiment above is not that global block.
