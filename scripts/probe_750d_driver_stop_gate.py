# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute the native driver stop wait, optionally through full driver return.

Missing-event cases stop before blocking. Ready cases retain the native driver
frame through the two following calls. Full-stop mode connects the original
processing teardown and remaining peer stops without stubbing their returns.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256
from native_750d_processing_stop import (SOURCE_RANGES as PROCESSING_RANGES,
    ACTIVE_RANGES, targets as processing_targets, table_sources,
    configuration as processing_configuration)


def probe(data, *, full_stop=False, active_processing=False):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    if active_processing and not full_stop:
        raise ValueError('Active processing requires the full-stop replay')
    from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_READ,
                         UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_CPSR,
                                   UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR,
                                   UC_ARM_REG_PC)
    base, delta, app_delta = 0xfe0a0000, 0x7e7473e0, 0xfcc82368
    event, stack, stop = 0x100000, 0x10d000, 0x10f000
    driver, raw, shadow = 0x1ac1830, 0x1ac2220, 0x200000
    trigger = 0xd0037450
    ranges = ((0xfe750e8a, 0xfe750ea8), (0xfe750eb2, 0xfe750eb6),
              (0xfe750eca, 0xfe750eda), (0xfe74b102, 0xfe74b10a),
              (0xfe74efa4, 0xfe74efae), (0xfe74ef5e, 0xfe74ef68),
              (0x44c, 0x470), (0x230, 0x23a),
              (0xfe74fb9e, 0xfe74fc12), (0xfe749dba, 0xfe749e12),
              (0xfe74bbd4, 0xfe74bc06), (0xfe74bda2, 0xfe74bddc),
              (0xfe74f9b4, 0xfe74f9b8),
              (0xfe750d04, 0xfe750d16), (0xfe74fc2a, 0xfe74fc44),
              (0xfe74fc54, 0xfe74fc58),
              (0xfe749d84, 0xfe749dba), (0xfe74bcd4, 0xfe74bcf2),
              (0xfe74f1e8, 0xfe74f1ec),
              (0xfe839edc - app_delta, 0xfe839eec - app_delta),
              (0xfe839f3c - app_delta, 0xfe839f3e - app_delta),
              (0xfe751c04, 0xfe751c0c), (0xfe751c4c, 0xfe751c5a),
              (0xfe753806, 0xfe753814))
    kernel_ranges = ((0xfe74fb9e, 0xfe74fc12), (0xfe749d84, 0xfe749e12),
                     (0xfe74bbd4, 0xfe74bc06), (0xfe74bda2, 0xfe74bddc),
                     (0xfe74bcd4, 0xfe74bcf2), (0xfe74f9b4, 0xfe74f9b8))
    ranges += tuple((lo - delta, hi - delta) for lo, hi in kernel_ranges)
    source_ranges = PROCESSING_RANGES + (ACTIVE_RANGES if active_processing else ())
    if full_stop:
        ranges += tuple((lo - app_delta, hi - app_delta) for lo, hi in source_ranges)
        ranges += ((0xfe750ed6, 0xfe750ef0), (0xfe750efc, 0xfe750f00),
                   (0xfe74f3e4, 0xfe74f3e8), (0xfe74f128, 0xfe74f12c),
                   (0xfe74f188, 0xfe74f18c), (0xfe74f238, 0xfe74f23c),
                   (0xfe752bc6, 0xfe752bd0), (0xfe752c70, 0xfe752c72),
                   (0xfe75342a, 0xfe753432), (0xfe753436, 0xfe753438),
                   (0x8000c426, 0x8000c434))
        ranges += tuple((lo - app_delta, hi - app_delta) for lo, hi in (
            (0xfe839690, 0xfe8396b0), (0xfe839b38, 0xfe839b40),
            (0xfe839b54, 0xfe839b58), (0xfe83a724, 0xfe83a730),
            (0xfe83a78a, 0xfe83a78c), (0xfe8395c4, 0xfe839642),
            (0xfe86f858, 0xfe86f85c), (0xfe86f878, 0xfe86f87c),
            (0xfe86f910, 0xfe86f920), (0xfe86f7e8, 0xfe86f7ec)))
        ranges += ((0xfe74f118, 0xfe74f11c), (0x8000c5fe, 0x8000c67e),
                   (0x8000c57e, 0x8000c5be), (0x8000c460, 0x8000c476),
                   (0x80003d22, 0x80003d2a), (0x80007bc4, 0x80007bce),
                   (0x80007b7e, 0x80007b88))
    cases = []
    inputs = [('missing_raw_bit', 0x6f, False, True),
              ('all_low_bits', 0x7f, False, True), ('timer_only', 0, True, True)]
    if full_stop:
        inputs.append(('raw_uninitialized', 0x7f, False, False))
        inputs.append(('raw_started', 0x7f, False, True))
    if active_processing:
        inputs = [(name, 0x7f, False, True) for name in
                  ('branch40_only', 'table_save_only', 'both_branches', 'raw_started')]
    for name, flags, timer, raw_initialized in inputs:
        branch40 = active_processing and name != 'table_save_only'
        save_tables = active_processing and name != 'branch40_only'
        processing_stores = processing_configuration(data, branch40, save_tables) if full_stop else []
        expected_targets = processing_targets(branch40, save_tables)
        sources = table_sources(data) if save_tables else []
        destinations = [0x104000 + index * 4096 for index in range(4)] if save_tables else []
        table_payloads = [struct.pack('<256I', *(0xc0000000 | (index << 16) | word
                                               for word in range(256))) for index in range(4)]
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        rx, rw = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
        uc.mem_map(base, (len(data) + 4095) & ~4095, rx)
        uc.mem_write(base, data)
        pages = ((0, 0xfe744d60),) + tuple((page, page + delta) for page in (
            0x80002000, 0x80003000, 0x80004000, 0x80007000,
            0x80008000, 0x80009000, 0x8000a000, 0x8000c000))
        pages += ((0x1bb7000, 0x1bb7000 + app_delta),)
        if full_stop:
            pages += ((0x8000f000, 0x8000f000 + delta),)
            existing = {page for page, _ in pages}
            for lo, hi in source_ranges + ((0xfe839690, 0xfe8396b0),
                                              (0xfe83a724, 0xfe83a78c)):
                # Reviewed helpers also load forward PC-relative literals;
                # their pages are read-only and outside executable guards.
                for page in range((lo - app_delta) & ~4095,
                                  ((hi + 1023 - app_delta) & ~4095) + 4096, 4096):
                    if page not in existing:
                        pages += ((page, page + app_delta),)
                        existing.add(page)
            pages += ((0x1d71000, 0x1d71000 + app_delta),)
        for page, source in pages:
            uc.mem_map(page, 4096, rx)
            uc.mem_write(page, data[source - base:source - base + 4096])
        for address, size in ((event, 0xe000), (0x1ac0000, 0x10000),
                              (shadow, 0x60000), (0xd0037000, 4096)):
            uc.mem_map(address, size, rw)
        for address in (0xd0004000, 0xd0008000):
            uc.mem_map(address, 4096, rw if full_stop and address == 0xd0008000 else 0)
        for address in (shadow + 0x4000, shadow + 0x8000):
            if not full_stop or address != shadow + 0x8000:
                uc.mem_protect(address, 4096, 0)
        if full_stop:
            uc.mem_map(0x1ad7000, 0x3000, rw)
            for page in sorted({address & ~4095 for address, _ in processing_stores}):
                uc.mem_map(page, 4096, rw)
            for page in sorted({address & ~4095 for address in sources}):
                if not any(lo <= page and page + 4095 <= hi for lo, hi, _ in uc.mem_regions()):
                    uc.mem_map(page, 4096, rw)
        uc.mem_map(stop, 4096, rx)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def word(address):
            return struct.unpack('<I', uc.mem_read(address, 4))[0]

        put(raw, int(raw_initialized))
        put(raw + 28, 1)
        put(raw + 36, 0x5c62c000)
        put(raw + 44, 34)
        before_raw = bytes(uc.mem_read(raw, 48))
        put(driver + 40, int(timer))
        put(driver + 44, 0xe0002)
        put(event + 8, flags)
        put(event + 16, 7)
        put(0x1ac05b8, event)
        put(0x1ac011c, 1)
        put(0x1ac40a4, shadow)
        if active_processing:
            put(0x1ad7ba8 + 40, int(branch40))
            put(0x1ad7ba8 + 44, int(save_tables))
            for index, (source, destination, payload) in enumerate(zip(sources, destinations, table_payloads)):
                put(0x1ad7ba8 + 64 + index * 4, destination)
                uc.mem_write(source, payload)
                uc.mem_write(shadow + (source & 0x7ffff), b'\x5a' * 1024)
                uc.mem_write(destination, b'\xcc' * 4096)
        uc.reg_write(UC_ARM_REG_CPSR, 0x13)
        errors, reached, writes, calls, wait_returns, processing_calls = [], [], [], [], [], []
        table_reads, table_writes = [], []
        boundary = stop
        allowed = {driver + 40, event + 8, trigger, shadow + (trigger & 0x7ffff)}
        driver_targets = [0xfe750e8a, 0xfe74f1e8, 0xfe751c04]
        if full_stop:
            driver_targets += [0xfe74f3e4, 0xfe752bc6, 0xfe75342a,
                               0xfe74f128, 0xfe74f188, 0xfe74f238]
            for address, _ in processing_stores + [(0xd0008090, 0x80000000)]:
                allowed |= {address, shadow + (address & 0x7ffff)}
        if name == 'raw_started':
            allowed |= {raw + 36, 0x1ad81c8}
            for address in (0xd0004100, 0xd0004104, 0xd0004108, 0xd0037014):
                allowed |= {address, shadow + (address & 0x7ffff)}

        def code_guard(emulator, address, size, _):
            if address == 0xfe750ea4:
                wait_returns.append((emulator.reg_read(UC_ARM_REG_R0),
                                     emulator.reg_read(UC_ARM_REG_SP),
                                     emulator.reg_read(UC_ARM_REG_CPSR) & 0x80))
            if address == boundary:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address and address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected code {address:#x}')
                emulator.emu_stop()
            if address in driver_targets:
                calls.append(address)
            if full_stop and address + app_delta in expected_targets:
                processing_calls.append(address + app_delta)

        def read_guard(emulator, _access, address, size, _value, _):
            if 0xd0000000 <= address < 0xe0000000:
                if size == 4 and any(source <= address < source + 1024 and address % 4 == 0
                                     for source in sources):
                    table_reads.append(address)
                else:
                    errors.append(f'Unexpected physical register read {address:#x}/{size}')
                    emulator.emu_stop()

        def write_guard(emulator, _access, address, size, value, _):
            if stack - 256 <= address and address + size <= stack:
                return
            if size == 4 and any(destination <= address < destination + 1024 and address % 4 == 0
                                 for destination in destinations):
                table_writes.append((address, value))
                return
            if size != 4 or address not in allowed:
                errors.append(f'Unexpected store {address:#x}/{size}')
                emulator.emu_stop()
            writes.append((address, value))

        for hook, callback in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                               (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(hook, callback)

        def run(entry, target, *, thumb=True):
            nonlocal boundary
            boundary = target
            reached.clear()
            uc.reg_write(UC_ARM_REG_SP, stack)
            uc.reg_write(UC_ARM_REG_LR, stop | 1)
            try:
                uc.emu_start(entry | int(thumb), base + len(data),
                             count=16384 if active_processing else (2048 if full_stop else 512),
                             timeout=500_000)
            except UcError as exc:
                raise RuntimeError(f'{name}: {exc} at {uc.reg_read(UC_ARM_REG_PC):#x}; '
                                   f'LR={uc.reg_read(UC_ARM_REG_LR):#x}') from exc
            if errors or reached != [target]:
                raise RuntimeError(f'{name}: {errors}/{reached}')

        initial_start_stores = []
        if name == 'raw_started':
            for address in (0xd0004000, shadow + 0x4000):
                uc.mem_protect(address, 4096, rw)
            run(0xfe74f118, stop, thumb=False)
            for address in (0xd0004000, shadow + 0x4000):
                uc.mem_protect(address, 4096, 0)
            start_commands = [(0xd0004108, 0x1c62c000), (0xd0004104, 0x20000000),
                              (0xd0004100, 1), (0xd0037014, 34), (0xd0008090, 1)]
            initial_start_stores = [(address, value) for address, value in writes
                                    if address >= 0xd0000000]
            if (initial_start_stores != start_commands or word(raw + 36)
                    or len(writes) != 2 * len(start_commands) + 2
                    or [(a, v) for a, v in writes if a in (raw + 36, 0x1ad81c8)]
                       != [(0x1ad81c8, 0), (raw + 36, 0)]
                    or any(word(shadow + (a & 0x7ffff)) != v for a, v in start_commands)
                    or uc.reg_read(UC_ARM_REG_SP) != stack
                    or uc.reg_read(UC_ARM_REG_R0) != 0
                    or uc.reg_read(UC_ARM_REG_CPSR) & 0x80):
                raise RuntimeError(f'Wrong native RAW start before full stop: {writes}')
            before_raw = bytes(uc.mem_read(raw, 48))
            writes.clear()
        if timer:
            run(0xfe750d04, stop)
            if (writes != [(event + 8, 0x8000007f)]
                    or bytes(uc.mem_read(raw, 48)) != before_raw
                    or uc.reg_read(UC_ARM_REG_SP) != stack
                    or uc.reg_read(UC_ARM_REG_CPSR) & 0x80):
                raise RuntimeError('Unexpected native timer publication')
        after_timer = word(event + 8)
        before_channel = bytes(uc.mem_read(0xd0004000, 4096))
        before_packing = word(0xd0037014)
        writes.clear()
        ready = after_timer & 0x7f == 0x7f
        target = (stop if full_stop else 0xfe74f3e4) if ready else 0xfe74bddc
        run(0xfe750e8a, target)
        expected = [(driver + 40, 1)]
        if ready:
            expected += [(shadow + (trigger & 0x7ffff), 0x80000000),
                         (trigger, 0x80000000)]
            if full_stop:
                for address, value in processing_stores + ([(0xd0008090, 0x80000000)]
                                                           if raw_initialized else []):
                    expected += [(shadow + (address & 0x7ffff), value), (address, value)]
        if (writes != expected or bytes(uc.mem_read(raw, 48)) != before_raw
                or bytes(uc.mem_read(0xd0004000, 4096)) != before_channel
                or word(0xd0037014) != before_packing
                or word(event + 8) != after_timer or word(driver + 4)
                or word(driver + 40) != 1
                or ready and (uc.reg_read(UC_ARM_REG_SP) != (stack if full_stop else stack - 16)
                              or uc.reg_read(UC_ARM_REG_R0) != 0
                              or uc.reg_read(UC_ARM_REG_CPSR) & 0x80)):
            raise RuntimeError(f'{name}: unexpected stop state/writes {writes}')
        if calls != (driver_targets if ready else [0xfe750e8a]):
            raise RuntimeError('Unexpected stop call sequence')
        if processing_calls != (expected_targets if full_stop and ready else []):
            raise RuntimeError('Wrong connected processing-stop call order')
        if table_reads != [source + offset for source in sources for offset in range(0, 1024, 4)]:
            raise RuntimeError('Wrong physical table-read order or count')
        expected_table_writes = [(destination + offset, struct.unpack_from('<I', payload, offset)[0])
                                 for destination, payload in zip(destinations, table_payloads)
                                 for offset in range(0, 1024, 4)]
        if table_writes != expected_table_writes:
            raise RuntimeError('Wrong table-save destination, value or order')
        for destination, payload in zip(destinations, table_payloads):
            if bytes(uc.mem_read(destination, 4096)) != payload + b'\xcc' * 3072:
                raise RuntimeError('Native table save changed bytes beyond its exact 1 KiB output')
        if wait_returns != ([(0, stack - 16, 0)] if ready else []):
            raise RuntimeError('Wrong native event-wait return or driver frame')
        cases.append({'case': name, 'supplied_event_flags': hex(flags),
                      'native_timer_called': timer, 'flags_at_driver_entry': hex(after_timer),
                      'wait_passed': ready, 'stopped_before': hex(target),
                      'wait_native_return_value': 0 if ready else None,
                      'native_calls_reached': [hex(address) for address in calls],
                      'stores': [[hex(address), hex(value)] for address, value in writes],
                      'event_flags_preserved': True, 'raw_state_preserved': True,
                      'pending_address_after': hex(word(raw + 36)),
                      'driver_timer_enabled_after': True})
        if full_stop:
            cases[-1].update({'raw_initialized': raw_initialized,
                             'initial_native_raw_start_stores': [[hex(a), hex(v)]
                                                                 for a, v in initial_start_stores],
                             'driver_native_return_reached': ready,
                             'driver_return_value': 0 if ready else None,
                             'processing_calls': [hex(address) for address in processing_calls],
                             'processing_physical_store_count': len(processing_stores) if ready else 0,
                             'raw_stop_trigger_written': ready and raw_initialized})
        if active_processing:
            cases[-1].update({'processing_branch40': branch40, 'processing_table_save': save_tables,
                             'physical_table_read_count': len(table_reads),
                             'saved_tables': [{'physical_source': hex(source), 'destination': hex(destination),
                                               'bytes': 1024, 'sha256': hashlib.sha256(payload).hexdigest(),
                                               'trailing_3072_bytes_preserved': True}
                                              for source, destination, payload in zip(sources, destinations, table_payloads)]})
    if active_processing:
        return {'main_code_sha256': MAIN_SHA256, 'passed': True, 'cases': cases,
                'native_calls_stubbed': False, 'physical_reads_limited_to_four_fixed_tables': True,
                'full_stop_driver_executed': True, 'camera_binding_enabled': False,
                'frame_lease_validated': False,
                'limits': 'Complete non-alternate StopDriver with processing branch40 and/or '
                          'table-save branch44 enabled, driver +36 zero and other peer modules '
                          'inactive. Supplied no-waiter event state, zero processing guards, '
                          'register shadows and passive processing-table RAM. The original '
                          'loops read exactly 256 words from each of four tables into supplied '
                          '1 KiB destinations; distinct shadows cannot satisfy the copy checks. '
                          'No physical reads outside these four tables are allowed. Commands '
                          'and shadows are checked in exact order. One case first invokes '
                          'actual RAW start, then revokes channel access for the entire stop. '
                          'Every case reaches the native driver return with RAW state preserved. '
                          'No physical peripheral response, sensor pixels, DMA drain, '
                          'completed-frame/cache ownership, alternate stop or camera access.'}
    if full_stop:
        return {'main_code_sha256': MAIN_SHA256, 'passed': True, 'cases': cases,
                'native_calls_stubbed': False, 'physical_register_reads': False,
                'full_stop_driver_executed': True, 'camera_binding_enabled': False,
                'frame_lease_validated': False,
                'limits': 'Complete non-alternate StopDriver with driver +36 zero, '
                          'inactive peer components, extra processing disabled and zero '
                          'processing guards. No-waiter event/kernel state and passive '
                          'register/shadow RAM are supplied. Missing bits stop before '
                          'blocking; ready cases execute every remaining native call '
                          'through the original caller return. The separate original '
                          'timer invocation is not an IRQ/scheduling simulation. RAW '
                          'channel/shadow pages remain inaccessible. Initialized RAW '
                          'stop writes its trigger; full 48-byte RAW state and pending '
                          'value remain unchanged. One case first executes original RAW '
                          'start, which consumes pending and programs the unmapped marker '
                          'as a channel destination; channel access is then revoked for '
                          'the entire driver stop. All physical reads are rejected. '
                          'No live peripheral semantics, DMA drain, pixels, completed '
                          'frame, cache coherence, active/alternate teardown or lease proof.'}
    return {'main_code_sha256': MAIN_SHA256, 'passed': True, 'cases': cases,
            'native_calls_stubbed': False, 'physical_register_reads': False,
            'full_stop_driver_executed': False, 'camera_binding_enabled': False,
            'frame_lease_validated': False,
            'limits': 'Supplied non-alternate driver, initialized RAW state with an unmapped '
                      'pending-address marker, inactive preparatory/processing components, '
                      'no-waiter kernel event object and native shadow pointer. Missing-bit '
                      'case stops before blocking. Ready cases execute StopDriver entry, '
                      'IRQ helpers, full native event wait and two following calls, then '
                      'stop before processing teardown import FE74F3E4. Timer-only case '
                      'separately invokes the original enabled callback before driver entry; '
                      'IRQ registration, scheduling and callback timing are not simulated. '
                      'RAW channel/trigger and their shadow pages are inaccessible. '
                      'The processing-stop trigger is passive RAM. No sensor pixels, '
                      'DMA drain, full teardown, cache coherence or frame ownership proof.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    parser.add_argument('--full-stop', action='store_true',
                        help='Execute the complete inactive-peer, non-alternate stop path')
    parser.add_argument('--active-processing', action='store_true',
                        help='Also execute processing branches and native table saves; requires --full-stop')
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes(), full_stop=args.full_stop,
                           active_processing=args.active_processing), indent=2))


if __name__ == '__main__':
    main()
