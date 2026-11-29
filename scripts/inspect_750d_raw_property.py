# SPDX-License-Identifier: GPL-2.0-or-later
"""Run Canon's package getter on identified private 750D property data.

This executes the package parser directly, not the higher-level registry or a
camera boot. The optional dump replay retains its service/formatting cuts.
No firmware bytes, pixels or filesystem operations are included in the report.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256
from probe_750d_raw_dump import GEOMETRY_OFFSETS, probe as dump_probe

PROPERTY_SHA256 = '5b10b12e4830d567d3df5c771aab60e92f0d79df119661baaba937d9732e8575'


def inspect(main_data, property_data):
    if len(main_data) != 0xcfb688 or hashlib.sha256(main_data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    if len(property_data) != 0x15b6b0 or hashlib.sha256(property_data).hexdigest() != PROPERTY_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 property record')
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR)
    base, package, output, stack, stop = 0xfe0a0000, 0xfdcc0000, 0x100000, 0x10d000, 0x10f000
    cases = []
    # Neighbor properties check real record traversal; absent IDs check both
    # property and group sentinel paths without supplying their return values.
    for property_id, expected_offset, expected_size in (
            (0x30039, 0x98c68, 0xee4), (0x30038, 0x8cd50, 0xbf10),
            (0x3003d, 0x99b54, 0x3c8), (0x3003a, None, None),
            (0x7f0000, None, None)):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        for address, blob in ((base, main_data), (package, property_data)):
            uc.mem_map(address, (len(blob) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
            uc.mem_write(address, blob)
        for address in (output, stack - 4096):
            uc.mem_map(address, 4096, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
        canaries = struct.pack('<II', 0xa5a5a5a5, 0x5a5a5a5a)
        uc.mem_write(output, canaries)
        errors, returned, reads = [], [], []

        def code_guard(emulator, address, size, _):
            if address == stop:
                returned.append(True)
                emulator.emu_stop()
            elif not any(lo <= address and address + size <= hi for lo, hi in
                         ((0xfe445f4c, 0xfe445fd4), (0xfe44a03a, 0xfe44a05a))):
                errors.append(f'Unexpected package code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if package <= address < address + size <= package + len(property_data):
                reads.append(address - package)
            elif not (base <= address < address + size <= base + len(main_data)
                      or stack - 4096 <= address < address + size <= stack):
                errors.append(f'Unexpected package read {address:#x}/{size}')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, _value, _):
            if not (stack - 4096 <= address < address + size <= stack
                    or output <= address < address + size <= output + 8):
                errors.append(f'Unexpected package write {address:#x}/{size}')
                emulator.emu_stop()

        for kind, hook in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                           (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(kind, hook)
        for reg, value in ((UC_ARM_REG_R0, property_id), (UC_ARM_REG_R1, package + 8),
                           (UC_ARM_REG_R2, output), (UC_ARM_REG_R3, output + 4),
                           (UC_ARM_REG_SP, stack), (UC_ARM_REG_LR, stop | 1)):
            uc.reg_write(reg, value)
        uc.emu_start(0xfe445f4d, base + len(main_data), count=20000, timeout=500_000)
        if errors or returned != [True] or uc.reg_read(UC_ARM_REG_SP) != stack:
            raise RuntimeError(f'Incomplete package getter: {errors}/{returned}')
        result = uc.reg_read(UC_ARM_REG_R0)
        pointer, size = struct.unpack('<II', uc.mem_read(output, 8))
        if expected_offset is None:
            if not result or bytes(uc.mem_read(output, 8)) != canaries:
                raise RuntimeError('Absent property changed output or returned success')
        elif result or (pointer, size) != (package + expected_offset, expected_size):
            raise RuntimeError('Wrong native property location or length')
        cases.append({'property_id': hex(property_id), 'native_return': hex(result),
                      'payload_offset': expected_offset, 'payload_length': expected_size,
                      'package_reads': len(reads), 'outputs_unchanged': expected_offset is None})
    payload = property_data[0x98c68:0x98c68 + 0xee4]
    replay = dump_probe(main_data, geometry_payload=payload)
    dimensions = []
    for mode, offset in sorted(GEOMETRY_OFFSETS.items()):
        width, height = struct.unpack_from('<HH', payload, offset)
        dimensions.append({'supplied_mode': mode, 'width': width, 'height': height,
                           'bytes_at_14_bits': width * height * 14 // 8,
                           'bytes_at_16_bits': width * height * 2})
    return {'passed': True, 'main_code_sha256': MAIN_SHA256,
            'property_record_sha256': PROPERTY_SHA256,
            'package_getter': '0xfe445f4c', 'package_argument_offset': 8,
            'lookup_cases': cases, 'firmware_default_geometry': dimensions,
            'dump_replay': replay, 'higher_level_property_registry_executed': False,
            'live_mode_mapping_validated': False, 'actual_pixels_obtained': False,
            'camera_binding_enabled': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    parser.add_argument('property_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect(args.main_record.read_bytes(), args.property_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
