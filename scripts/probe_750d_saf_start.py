# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the initialized SAF start with native logging filter and register writers.

All inputs and register RAM are supplied. No physical interrupt, pixel DMA,
camera mode selection or cache contract is modeled.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256
from probe_750d_peer_data import probe as peer_data_probe


def probe(data, dimensions=(112, 31)):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    layout = peer_data_probe(data)
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_R0,
                                   UC_ARM_REG_CPSR, UC_ARM_REG_SP, UC_ARM_REG_LR)
    base, delta, low_source = 0xfe0a0000, 0x7e7473e0, 0xfe744d60
    saf, descriptor, shadow = 0x1ac22d0, 0x1ad7470, 0x200000
    stack, stop, channel = 0x10d000, 0x10f000, 3
    pending, channel_base = 0x5e000000, 0xd0004300
    width, height_minus_one = dimensions
    if not 0 <= width <= 0xffffffff or not 0 <= height_minus_one <= 0xffffffff:
        raise ValueError('Expected uint32 geometry fixtures')
    ranges = ((0xfe83a61a, 0xfe83a6e2), (0xfe83a0c4, 0xfe83a134),
              (0xfe8a48cc, 0xfe8a48de), (0xfe8a4994, 0xfe8a499e),
              (0xfe86f080, 0xfe86f08a), (0xfe86f0a8, 0xfe86f0b2),
              (0xfe86f850, 0xfe86f85c), (0xfe86f878, 0xfe86f87c),
              (0xfe86f890, 0xfe86f894), (0xfe86f910, 0xfe86f920),
              (0xfe897ca8, 0xfe897cc0), (0xfe920660, 0xfe92067a),
              (0x80003d22, 0x80003d2a), (0x80007bc4, 0x80007bce),
              (0x80007b7e, 0x80007b88), (0x44c, 0x470),
              (0x8000c426, 0x8000c434), (0x8000c454, 0x8000c4a8),
              (0x8000c57e, 0x8000c5be), (0x8000c5fe, 0x8000c73a))
    ranges += ((0xfe920328, 0xfe920334), (0xfe92036a, 0xfe92038a),
               (0xfe920590, 0xfe9205a8))
    cases = []
    definitions = [(first_data, has_data, alternate, component_bits, irq)
                   for first_data in (False, True) for has_data in (False, True)
                   for alternate in (False, True)
                   for component_bits in (0, 1, 2, 3) for irq in (0, 0x80)]
    for first_data, has_data, alternate, component_bits, irq in definitions:
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        rx, rw = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
        uc.mem_map(base, (len(data) + 4095) & ~4095, rx)
        uc.mem_write(base, data)
        for page, source in ((0, low_source),) + tuple((page, page + delta) for page in
                (0x80003000, 0x80007000, 0x8000c000, 0x8000f000)):
            uc.mem_map(page, 4096, rx)
            uc.mem_write(page, data[source - base:source - base + 4096])
        for page, size in ((0x100000, 0xe000), (0x1ac0000, 0x8000),
                           (0x1ad7000, 8192), (shadow, 0x60000),
                           (0xd0004000, 4096), (0xd0008000, 4096),
                           (0xd0011000, 4096), (0xd0045000, 4096), (0xd0037000, 4096)):
            uc.mem_map(page, size, rw)
        uc.mem_map(stop, 4096, rx)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def word(address):
            return struct.unpack('<I', uc.mem_read(address, 4))[0]

        put(saf, 1)
        put(saf + 4, component_bits)
        put(saf + 24, int(alternate))
        put(saf + 28, 0x5c000000 if first_data else 0)
        put(saf + 32, pending if has_data else 0)
        put(saf + 36, 2)
        put(saf + 40, channel)
        table_source = int(layout['saf_table_source'], 16)
        uc.mem_write(0x1ac7f20, data[table_source - base:table_source - base + 24])
        put(descriptor + 24, width)
        put(descriptor + 32, height_minus_one)
        put(0x1ac40a4, shadow)
        # Null logger context selects the real logger's native fast return.
        put(0x1ac01a8, 0)
        physical_registers = tuple(range(channel_base, channel_base + 0x44, 4)) + (
            0xd0011030, 0xd001102c, 0xd0011400, 0xd0011404,
            0xd0008c00, 0xd0008000, 0xd004528c, 0xd00452a0)
        physical_registers += tuple(range(0xd0004200, 0xd0004244, 4)) + (
            0xd0037240, 0xd0037244, 0xd0008d00, 0xd0008510)
        writable = {saf + 4, saf + 28, saf + 32, 0x1ad81c4 + channel * 4, 0x1ad81cc,
                    *physical_registers,
                    *(shadow + (reg & 0x7ffff) for reg in physical_registers)}
        errors, reached, stores, logger_calls = [], [], [], []

        def code_guard(emulator, address, size, _):
            if address == stop:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address and address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected SAF start code {address:#x}')
                emulator.emu_stop()
            if address == 0xfe8a48cc:
                logger_calls.append(emulator.reg_read(UC_ARM_REG_R0))

        def read_guard(emulator, _access, address, size, _value, _):
            if 0xd0000000 <= address < 0xe0000000:
                errors.append(f'Unexpected physical register read {address:#x}/{size}')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, value, _):
            if stack - 512 <= address and address + size <= stack:
                return
            if size != 4 or address not in writable:
                errors.append(f'Unexpected SAF write {address:#x}/{size}')
                emulator.emu_stop()
            if address in physical_registers:
                stores.append([hex(address), hex(value)])

        for kind, hook in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                           (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(kind, hook)
        uc.reg_write(UC_ARM_REG_SP, stack)
        uc.reg_write(UC_ARM_REG_LR, stop | 1)
        uc.reg_write(UC_ARM_REG_CPSR, 0x13 | irq)
        uc.emu_start(0xfe83a61b, base + len(data), count=1600, timeout=500_000)
        if (errors or reached != [stop] or uc.reg_read(UC_ARM_REG_SP) != stack
                or uc.reg_read(UC_ARM_REG_CPSR) & 0x80 != irq
                or word(saf + 28) or word(saf + 32) or word(0x1ac01a8)):
            raise RuntimeError(f'Incomplete SAF start: {errors}/{reached}')
        first_bits = component_bits | 1
        after_first = component_bits if first_data else (0 if first_bits == 3 else first_bits)
        second_bits = after_first | 2
        expected_component = after_first if has_data else (0 if second_bits == 3 else second_bits)
        if word(saf + 4) != expected_component or len(logger_calls) != 1 + int(not first_data) + int(not has_data):
            raise RuntimeError(f'Wrong SAF mask/logger behavior {has_data}/{component_bits}: '
                               f'{word(saf + 4)}/{logger_calls}')
        expected_geometry = (width | ((height_minus_one << 16) & 0xffffffff)) & 0x7ffffffe

        def channel_stores(register, address):
            result = [(register + 0x40, 0), (register + 0x0c, 0),
                      (register + 0x10, expected_geometry)]
            result += [(register + offset, 0) for offset in
                       (0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 4, 4)]
            return result + [(register + 8, address & 0x3fffffff),
                             (register + 4, 0x20000000), (register, 1)]

        expected_stores = []
        if first_data:
            expected_stores += channel_stores(0xd0004200, 0x5c000000)
            expected_stores += [(0xd0037244, 0), (0xd0037244, 1), (0xd0037240, 1),
                                (0xd0008d00, 0), (0xd0008d00, 1), (0xd0008510, 1)]
        if has_data:
            expected_stores += channel_stores(channel_base, pending)
            expected_stores += ([(0xd001102c, 1), (0xd0011400, 0), (0xd0011404, 1)]
                               if alternate else [(0xd0011030, 1)])
            expected_stores += [(0xd0008c00, 0), (0xd0008c00, 1), (0xd0008000, 1),
                                (0xd00452a0, 0), (0xd00452a0, 1), (0xd004528c, 1)]
        if stores != [[hex(a), hex(v)] for a, v in expected_stores]:
            raise RuntimeError('Wrong native SAF command order')
        if any(word(reg) != word(shadow + (reg & 0x7ffff)) for reg in physical_registers):
            raise RuntimeError('SAF hardware-location and software-shadow writes diverged')
        cases.append({'first_pending_data': first_data, 'pending_data': has_data, 'alternate_path': alternate,
                      'supplied_component_bits': component_bits, 'incoming_irq_mask': irq,
                      'software_mask_after': word(saf + 4), 'logger_calls': len(logger_calls),
                      'physical_location_stores': stores})
    return {'main_code_sha256': MAIN_SHA256, 'passed': True,
            'supplied_descriptor_line_bytes': width,
            'supplied_descriptor_height_minus_one': height_minus_one, 'cases': cases,
            'native_logger_fast_return_executed': True, 'native_calls_stubbed': False,
            'physical_register_reads': False, 'supplied_first_channel': 2, 'supplied_second_channel': 3,
            'command_table_from_native_loader_descriptor': True,
            'hardware_completion_validated': False, 'camera_binding_enabled': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
