# Secondary address ring: initialization and index advancement

Reviewed December 3, 2026. PC-only native-code experiment for identified Canon 750D firmware 1.1.0. No camera, SD card, physical registers or image memory are accessed.

The [EVF address-publication experiment](750d-selected-writer.md#native-poolring-addresses-through-evf-publication) traced the secondary input to getter `0xFE26DAD4` and manager `0x27130`. This investigation executes its initializer and advancement function, rather than supplying all final ring slots directly.

## Original resource acquisition and initialization

Complete initializer `0xFE26D97E` calls complete resource getter `0xFE2054F0` with resource index 3. The getter accesses resource-manager `0x2B1E8` +4, requires admission halfword 1, changes it to 2, returns the native-computed address-list location and writes count 4 to the initializer's actual stack slot. Both functions return normally; no successful resource-getter result is supplied by the host.

The backing resource table, admission flag and its four address entries are supplied fixtures. Resource index 3 in this manager is **not** automatically the same resource as index 3 of pool getter `0xFE2CEDBC`; those are different services and data structures.

The original initializer copies all four returned addresses into ring +40..55 and clears the four words at +56..71. It publishes the list pointer at +32, sets +36 to `0xFFFFFFFF`, and sets +4/+8 to 0/2. It **does not initialize ring +24**, the read index used by the getter. Controls starting with read index 0 and 3 retain that value through initialization. This experiment therefore keeps the initial index explicitly supplied; it does not establish the camera's earlier reset ordering.

Four cases combine those two initial indices with zero or nonzero post-initialization slot words. Each case executes six original getter/advance pairs, covering wraparound. Pointer values remain supplied markers and are never dereferenced as pixels.

## Advancement does not establish buffer availability

Getter `0xFE26DAD4` returns ring +40 +4*current_index. Its logging body is explicitly omitted at checked continuation `0xFE26DAEE`; the native getter frame is retained and then returns normally. No logger return value is supplied or used.

Complete advancement function `0xFE26DAF8`:

1. Reads the current index at ring +24 and that slot's address.
2. Writes current_index +1 at +24 and the old slot's address at +28.
3. Resets the index to zero when it reaches four, then returns zero.

Instruction-level memory tracing confirms its only ring reads are +24 and the selected address word. It does not read the slot words at +56..71. Those words remain unchanged even with supplied values `1, 2, 3, 0xFFFFFFFF`. Free-word and nonzero-word cases follow the same pointer/index sequence. The probe also checks exact index/previous-pointer writes and untouched memory after the ring.

This demonstrates software pointer rotation, **not a completed-frame or safe-reuse contract**. Another caller must establish when advancement is appropriate. The meaning of individual slot bits, IRQ synchronization, live producer/consumer ordering and pixel completion are not inferred from this function. Nonzero test words are controls, not observations of real hardware activity.

## Reproduction and limits

```sh
python scripts/probe_750d_secondary_ring.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin
```

[Derived evidence](evidence/750d-secondary-ring.json) records four complete initializations and 24 getter/advance pairs. The aggregate verifier discovers the new probe, compares exact output and rejects wrong-length or wrong-hash inputs before Unicorn import. Code is read/execute, explicit state is read/write, physical reads are rejected and executable/write guards constrain each stage to 512 instructions / 0.5 seconds. Cortex-A9 executes the bounded scalar code, not a complete camera emulator.

Resource allocation and real address provisioning, the initial read-index reset, slot-bit ownership and the actual advancement caller remain open. This standalone experiment does not silently replace upstream state in earlier saved publication reports. Camera bindings remain disabled; milestones 4 and 5 remain partial.

The optional [EVF caller/packet replay](750d-evf-ring-packet.md) now compares the actual getter-only and advance-before-get callers and publishes their outputs. Earlier branch admission and physical completion remain outside that experiment.
