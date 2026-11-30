# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute the native driver stop wait through the processing-stop import.

Missing-event cases stop before blocking. Ready cases retain the native driver
frame through the two following calls; processing teardown is not stubbed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256


def probe(data):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_READ,
                         UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_CPSR,
                                   UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR)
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
    cases = []
    for name, flags, timer in (('missing_raw_bit', 0x6f, False),
                               ('all_low_bits', 0x7f, False),
                               ('timer_only', 0, True)):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        rx, rw = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
        uc.mem_map(base, (len(data) + 4095) & ~4095, rx)
        uc.mem_write(base, data)
        pages = ((0, 0xfe744d60),) + tuple((page, page + delta) for page in (
            0x80002000, 0x80003000, 0x80004000, 0x80007000,
            0x80008000, 0x80009000, 0x8000a000, 0x8000c000))
        pages += ((0x1bb7000, 0x1bb7000 + app_delta),)
        for page, source in pages:
            uc.mem_map(page, 4096, rx)
            uc.mem_write(page, data[source - base:source - base + 4096])
        for address, size in ((event, 0xe000), (0x1ac0000, 0x10000),
                              (shadow, 0x60000), (0xd0037000, 4096)):
            uc.mem_map(address, size, rw)
        for address in (0xd0004000, 0xd0008000):
            uc.mem_map(address, 4096, 0)
        for address in (shadow + 0x4000, shadow + 0x8000):
            uc.mem_protect(address, 4096, 0)
        uc.mem_map(stop, 4096, rx)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def word(address):
            return struct.unpack('<I', uc.mem_read(address, 4))[0]

        put(raw, 1)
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
        uc.reg_write(UC_ARM_REG_CPSR, 0x13)
        errors, reached, writes, calls, wait_returns = [], [], [], [], []
        boundary = stop
        allowed = {driver + 40, event + 8, trigger, shadow + (trigger & 0x7ffff)}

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
            if address in (0xfe750e8a, 0xfe74f1e8, 0xfe751c04):
                calls.append(address)

        def read_guard(emulator, _access, address, size, _value, _):
            if 0xd0000000 <= address < 0xe0000000:
                errors.append(f'Unexpected physical register read {address:#x}/{size}')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, value, _):
            if stack - 256 <= address and address + size <= stack:
                return
            if size != 4 or address not in allowed:
                errors.append(f'Unexpected store {address:#x}/{size}')
                emulator.emu_stop()
            writes.append((address, value))

        for hook, callback in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                               (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(hook, callback)

        def run(entry, target):
            nonlocal boundary
            boundary = target
            reached.clear()
            uc.reg_write(UC_ARM_REG_SP, stack)
            uc.reg_write(UC_ARM_REG_LR, stop | 1)
            uc.emu_start(entry | 1, base + len(data), count=512, timeout=500_000)
            if errors or reached != [target]:
                raise RuntimeError(f'{name}: {errors}/{reached}')

        if timer:
            run(0xfe750d04, stop)
            if (writes != [(event + 8, 0x8000007f)]
                    or bytes(uc.mem_read(raw, 48)) != before_raw
                    or uc.reg_read(UC_ARM_REG_SP) != stack
                    or uc.reg_read(UC_ARM_REG_CPSR) & 0x80):
                raise RuntimeError('Unexpected native timer publication')
        after_timer = word(event + 8)
        writes.clear()
        ready = after_timer & 0x7f == 0x7f
        target = 0xfe74f3e4 if ready else 0xfe74bddc
        run(0xfe750e8a, target)
        expected = [(driver + 40, 1)]
        if ready:
            expected += [(shadow + (trigger & 0x7ffff), 0x80000000),
                         (trigger, 0x80000000)]
        if (writes != expected or bytes(uc.mem_read(raw, 48)) != before_raw
                or word(event + 8) != after_timer or word(driver + 4)
                or word(driver + 40) != 1
                or ready and (uc.reg_read(UC_ARM_REG_SP) != stack - 16
                              or uc.reg_read(UC_ARM_REG_R0) != 0
                              or uc.reg_read(UC_ARM_REG_CPSR) & 0x80)):
            raise RuntimeError(f'{name}: unexpected stop state/writes {writes}')
        if calls != ([0xfe750e8a, 0xfe74f1e8, 0xfe751c04] if ready else [0xfe750e8a]):
            raise RuntimeError('Unexpected stop call sequence')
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
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
