# SPDX-License-Identifier: GPL-2.0-or-later
"""Trace Vtimer registration preparation and its native driver-event callback.

Registration/helper/logging cuts are explicit. The IRQ handler is invoked on
the PC, not physically delivered. Timer acknowledgement is passive RAM; RAW
state, channel status, addresses and pixel data are not consulted.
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
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                   UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
                                   UC_ARM_REG_CPSR, UC_ARM_REG_SP, UC_ARM_REG_LR)
    base, delta = 0xfe0a0000, 0x7e7473e0
    stack, stop, event, driver = 0x10d000, 0x10f000, 0x100000, 0x1ac1830
    callback_slot, ack, output = 0x1ac22cc, 0xd206d180, 0x101000
    callback = struct.unpack_from('<I', data, 0xfe7510e8 - base)[0]
    if (callback != ((0xfe750d04 - delta) | 1)
            or struct.unpack_from('<I', data, 0xfe83a05c - base)[0] != callback_slot
            or struct.unpack_from('<I', data, 0xfe920f3c - base)[0] != ack):
        raise RuntimeError('Unexpected native Vtimer registration or acknowledgement')
    results = []
    for install, enabled in ((False, False), (False, True), (True, False), (True, True)):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        rx, rw = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
        uc.mem_map(base, (len(data) + 4095) & ~4095, rx)
        uc.mem_write(base, data)
        for page, source in ((0, 0xfe744d60), (0x1000, 0xfe745d60), *(
                (page, page + delta) for page in (0x80002000, 0x80003000, 0x80004000,
                                                 0x80007000, 0x80008000, 0x80009000,
                                                 0x8000a000, 0x8000f000))):
            uc.mem_map(page, 4096, rx)
            uc.mem_write(page, data[source - base:source - base + 4096])
        for page, size in ((event, 0xe000), (0x1ac0000, 0x3000), (ack & ~4095, 4096)):
            uc.mem_map(page, size, rw)
        uc.mem_map(stop, 4096, rx)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def word(address):
            return struct.unpack('<I', uc.mem_read(address, 4))[0]

        put(driver + 4, 0x22)
        put(driver + 40, int(enabled))
        put(driver + 44, 0xe0002)
        put(0x1ac05b8, event)
        put(0x1ac011c, 1)
        put(event + 8, 0x200)
        put(event + 16, 7)
        put(ack, 0xdeadbeef)
        os_ranges = ((0xfe74fc2a, 0xfe74fc58), (0xfe749d84, 0xfe749e12),
                     (0xfe74bbd4, 0xfe74bc06), (0xfe74bcd4, 0xfe74bcf2),
                     (0xfe74f9b4, 0xfe74f9b8))
        ranges = ((0xfe839ff8, 0xfe839ffc), (0xfe83a000, 0xfe83a00e),
                  (0xfe83a012, 0xfe83a020), (0xfe839fc0, 0xfe839fe2),
                  (0xfe920d76, 0xfe920d80), (0xfe750d04 - delta, 0xfe750d16 - delta),
                  (0x230, 0x23a), (0xfe74bda2, 0xfe74bddc),
                  (0xfe74f9b4, 0xfe74f9b8)) + os_ranges
        ranges += tuple((lo - delta, hi - delta) for lo, hi in os_ranges)
        errors, reached, stores, hardware_reads = [], [], [], []
        boundary = stop

        def code_guard(emulator, address, size, _):
            if address == boundary:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address < address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected Vtimer code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if 0x1ac2220 <= address < 0x1ac2250:
                errors.append('Vtimer consulted RAW state')
                emulator.emu_stop()
            if 0xd0000000 <= address < 0xe0000000:
                hardware_reads.append(address)
                if (address, size) != (ack, 4):
                    errors.append(f'Unexpected physical read {address:#x}/{size}')
                    emulator.emu_stop()

        def write_guard(emulator, _access, address, size, value, _):
            if stack - 256 <= address < address + size <= stack:
                return
            if size != 4 or address not in (callback_slot, ack, event + 8, output):
                errors.append(f'Unexpected Vtimer write {address:#x}/{size}')
                emulator.emu_stop()
            stores.append((address, value))

        for kind, hook in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                           (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(kind, hook)

        def run(entry, target, *, fresh=False):
            nonlocal boundary
            reached.clear()
            boundary = target
            if fresh:
                uc.reg_write(UC_ARM_REG_CPSR, 0x13)
                uc.reg_write(UC_ARM_REG_SP, stack)
                uc.reg_write(UC_ARM_REG_LR, stop | 1)
            uc.emu_start(entry | 1, base + len(data), count=512, timeout=500_000)
            if errors or reached != [target]:
                raise RuntimeError(f'Incomplete Vtimer stage {errors}/{reached}')

        uc.reg_write(UC_ARM_REG_R4, callback if install else 0)
        run(0xfe839ff8, 0xfe839ffc, fresh=True)
        if word(callback_slot) != (callback if install else 0):
            raise RuntimeError('Native Vtimer callback store failed')
        registrations = []
        for entry, irq, handler in ((0xfe83a000, 278, 0x1bb7c55), (0xfe83a012, 326, 0x1bb7c59)):
            run(entry, 0xfe86f908, fresh=True)
            args = [uc.reg_read(reg) for reg in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
            if args[1:] != [irq, handler, 0]:
                raise RuntimeError('Wrong native timer IRQ preparation')
            registrations.append({'irq': irq, 'handler': hex(handler), 'argument': args[3]})
        stores.clear()
        run(0xfe839fc0, 0xfe8a48cc, fresh=True)
        # Explicit logger cut. The saved IRQ-handler frame remains in place.
        run(0xfe839fd0, stop)
        expected_flags = 0x8000027f if install and enabled else 0x200
        expected_stores = [(ack, 1)] + ([(event + 8, expected_flags)] if install and enabled else [])
        if (stores != expected_stores or hardware_reads != [ack]
                or word(event + 8) != expected_flags or word(driver + 4) != 0x22
                or uc.reg_read(UC_ARM_REG_SP) != stack):
            raise RuntimeError('Wrong native Vtimer event publication or return')
        irq_stores = stores.copy()
        # Reuse the natively updated event word in the actual ALL-bit decision.
        # Missing bits stop before blocking; no scheduler or wakeup is supplied.
        put(output, 0xdeadbeef)
        put(stack, 0)
        for reg, value in ((UC_ARM_REG_R0, event), (UC_ARM_REG_R1, 0x8000007f),
                           (UC_ARM_REG_R2, 4), (UC_ARM_REG_R3, output)):
            uc.reg_write(reg, value)
        ready = install and enabled
        run(0xfe74bda2, stop if ready else 0xfe74bddc, fresh=True)
        if (word(output) != (expected_flags if ready else 0xdeadbeef)
                or word(event + 8) != expected_flags
                or ready and (uc.reg_read(UC_ARM_REG_R0) != 0
                              or uc.reg_read(UC_ARM_REG_SP) != stack)):
            raise RuntimeError('Wrong native start-gate decision after Vtimer')
        results.append({'callback_installed': install, 'driver_timer_enabled': enabled,
                        'registration_preparations': registrations,
                        'physical_location_reads': [hex(value) for value in hardware_reads],
                        'writes': [[hex(address), hex(value)] for address, value in irq_stores],
                        'event_flags_after': hex(expected_flags), 'driver_component_word_after': '0x22',
                        'native_all_bit_decision_satisfied': ready})
    return {'passed': True, 'main_code_sha256': MAIN_SHA256, 'cases': results,
            'driver_callback': hex(callback), 'vtimer_irq_handler_source': '0xfe839fc0',
            'irq_controller_registration_executed': False, 'physical_irq_delivery_emulated': False,
            'logger_executed': False, 'timer_acknowledgement_is_passive_ram': True,
            'raw_state_or_channel_consulted': False, 'pixels_or_lease_validated': False,
            'camera_binding_enabled': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
