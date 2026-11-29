# SPDX-License-Identifier: GPL-2.0-or-later
"""Run Canon's package getter on identified private 750D property data.

This checks the direct package parser, a separate native mode-registration
slice, and the dump caller with native registry lookup. Registry state remains
supplied; camera boot, filename formatting and file writing are not executed.
No firmware bytes or pixels are included in the report.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256
from probe_750d_raw_dump import GEOMETRY_OFFSETS, PROPERTY_SHA256, probe as dump_probe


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
                                   UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR)
    base, package, output, stack, stop = 0xfe0a0000, 0xfdcc0000, 0x100000, 0x10d000, 0x10f000
    cases, registration, consumers = [], None, None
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
        errors, returned, reads, table_writes = [], [], [], []
        boundary = stop
        ranges = ((0xfe445f4c, 0xfe445fd4), (0xfe44a03a, 0xfe44a05a))
        table_slots = {}
        state_slots = {}

        def code_guard(emulator, address, size, _):
            if address == boundary:
                returned.append(True)
                emulator.emu_stop()
            elif not any(lo <= address and address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected package code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if package <= address < address + size <= package + len(property_data):
                reads.append(address - package)
            elif not (base <= address < address + size <= base + len(main_data)
                      or stack - 4096 <= address < address + size <= stack
                      or output <= address < address + size <= output + 8
                      or (address in table_slots and size == 4)
                      or (address == 0x271e8 and size == 4)):
                errors.append(f'Unexpected package read {address:#x}/{size}')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, _value, _):
            if address in table_slots and size == 4:
                table_writes.append((address, _value))
                return
            if state_slots.get(address) == size:
                return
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
        if property_id == 0x30039:
            # Continue in a separate initialization slice, consuming the pointer
            # just published by the native getter. Earlier initializer calls,
            # allocation and later context construction remain unexecuted.
            table = struct.unpack_from('<I', main_data, 0xfe355544 - base)[0]
            special_table = struct.unpack_from('<I', main_data, 0xfe355548 - base)[0]
            if (table, special_table) != (0x4525c, 0x27200):
                raise RuntimeError('Unexpected native mode registration table')
            uc.mem_map(table & ~4095, 4096, UC_PROT_READ | UC_PROT_WRITE)
            uc.mem_map(special_table & ~4095, 4096, UC_PROT_READ | UC_PROT_WRITE)
            descriptors = [(mode, 88 + mode * 32) for mode in range(8)] + [(13, 344), (12, 440)]
            def slot(mode):
                return special_table if mode == 13 else table + mode * 4
            table_slots = {slot(mode): package + 0x98c68 + offset
                           for mode, offset in descriptors}
            ranges += ((0xfe0d42d0, 0xfe0d433e), (0xfe355146, 0xfe3551a6))
            boundary = 0xfe0d433e
            returned.clear()
            uc.reg_write(UC_ARM_REG_R4, output)
            uc.emu_start(0xfe0d42d1, base + len(main_data), count=512, timeout=500_000)
            expected_writes = [(slot(mode), package + 0x98c68 + offset)
                               for mode, offset in descriptors]
            if (errors or returned != [True] or table_writes != expected_writes
                    or uc.reg_read(UC_ARM_REG_SP) != stack):
                raise RuntimeError(f'Incomplete native mode registration: {errors}/{table_writes}')
            for address, value in expected_writes:
                if struct.unpack('<I', uc.mem_read(address, 4))[0] != value:
                    raise RuntimeError('Native mode table did not retain its pointer')
            registration = {'entry': '0xfe0d42d0', 'stop_before': hex(boundary),
                            'setter': '0xfe355146', 'table': hex(table),
                            'special_mode_13_slot': hex(special_table),
                            'consumes_native_lookup_pointer': True,
                            'entire_initializer_executed': False,
                            'descriptor_registrations': [
                                {'internal_mode': mode, 'property_payload_offset': offset,
                                 'table_slot': hex(slot(mode))} for mode, offset in descriptors]}
            # Read the actual registered descriptors without reseeding tables.
            # Zero-width defaults stop before the original diagnostic logger;
            # they must not be converted into successful descriptor returns.
            ranges += ((0xfe353df4, 0xfe353e72), (0xfe353e72, 0xfe353ee8),
                       (0xfe353ee8, 0xfe353f46), (0xfe3591a2, 0xfe3591b2),
                       (0xfe353f46, 0xfe353fe2))
            getter_checks = []
            for mode, offset in descriptors:
                getter = 0xfe353df4 if mode < 8 else 0xfe353e72 if mode == 12 else 0xfe353ee8
                width_offset = 4 if mode < 8 else 0
                width = struct.unpack_from('<H', property_data, 0x98c68 + offset + width_offset)[0]
                boundary = stop if width else 0xfe3ce0fc
                returned.clear()
                for reg, value in ((UC_ARM_REG_R0, mode), (UC_ARM_REG_SP, stack),
                                   (UC_ARM_REG_LR, stop | 1)):
                    uc.reg_write(reg, value)
                uc.emu_start(getter | 1, base + len(main_data), count=256, timeout=500_000)
                if errors or returned != [True]:
                    raise RuntimeError(f'Incomplete descriptor reader: {errors}/{returned}')
                if width and (uc.reg_read(UC_ARM_REG_R0) != package + 0x98c68 + offset
                              or uc.reg_read(UC_ARM_REG_SP) != stack):
                    raise RuntimeError('Wrong native descriptor return')
                getter_checks.append({'internal_mode': mode, 'getter': hex(getter),
                                      'default_width': width, 'returned_descriptor': bool(width),
                                      'stopped_before_diagnostic': not bool(width)})
            # This separate publication fragment uses the original header
            # pointer (payload + 6). The full metadata initializer is omitted.
            state_slots = {0x271e8: 4, 0x271ec: 4, 0x271fc: 2, 0x271fe: 2}
            ranges += ((0xfe354e88, 0xfe354e98),)
            header = pointer + 6
            boundary = 0xfe354e98
            returned.clear()
            from unicorn.arm_const import UC_ARM_REG_R6
            if struct.unpack_from('<I', main_data, 0xfe355090 - base)[0] != 0x271b8:
                raise RuntimeError('Unexpected native geometry metadata base')
            for reg, value in ((UC_ARM_REG_R0, header), (UC_ARM_REG_R1, 0),
                               (UC_ARM_REG_R6, 0x271b8), (UC_ARM_REG_SP, stack)):
                uc.reg_write(reg, value)
            uc.emu_start(0xfe354e89, base + len(main_data), count=32, timeout=500_000)
            if errors or returned != [True] or struct.unpack('<I', uc.mem_read(0x271e8, 4))[0] != header:
                raise RuntimeError('Native geometry header publication failed')
            if bytes(uc.mem_read(0x271fc, 4)) != property_data[0x98c68 + 18:0x98c68 + 22]:
                raise RuntimeError('Native geometry header fields were not published')
            # Existing code hooks retain a strict allowlist of twelve output
            # bytes. Result formulas are checked independently on the host.
            state_slots = {output + 0x100 + index * 2: 2 for index in range(6)}
            crop_checks = []
            for mode, offset in descriptors:
                width = struct.unpack_from('<H', property_data, 0x98c68 + offset + (4 if mode < 8 else 0))[0]
                if not width:
                    continue
                words = struct.unpack_from('<8H', property_data, 0x98c68 + offset)
                if mode < 8:
                    w, h = words[6] - words[4], words[7] - words[5]
                    margin_x, margin_y = struct.unpack_from('<HH', property_data, 0x98c68 + 6 + 52)
                    expected = [w, h, words[2] - margin_x - w,
                                words[3] - margin_y - h, words[0], words[1]]
                else:
                    w, h = words[4] - words[2], words[5] - words[3]
                    expected = [w, h, words[0] - w, words[1] - h, 1, 1]
                expected = [value & 0xffff for value in expected]
                uc.mem_write(output + 0x100, b'\xa5' * 12)
                boundary = stop
                returned.clear()
                for reg, value in ((UC_ARM_REG_R0, output + 0x100), (UC_ARM_REG_R1, mode),
                                   (UC_ARM_REG_SP, stack), (UC_ARM_REG_LR, stop | 1)):
                    uc.reg_write(reg, value)
                uc.emu_start(0xfe353f47, base + len(main_data), count=256, timeout=500_000)
                actual = list(struct.unpack('<6H', uc.mem_read(output + 0x100, 12)))
                if errors or returned != [True] or actual != expected or uc.reg_read(UC_ARM_REG_SP) != stack:
                    raise RuntimeError(f'Wrong native geometry result: {mode}/{errors}/{actual}/{expected}')
                crop_checks.append({'internal_mode': mode, 'output_u16_words': actual})
            # A real caller multiplies supplied coordinates by the final two
            # geometry words. Run its complete function with a fifth stack arg.
            ranges += ((0xfe358fe0, 0xfe359004),)
            scale_checks = []
            for geometry in crop_checks:
                mode = geometry['internal_mode']
                call_sp = stack - 16
                uc.mem_write(call_sp, struct.pack('<I', mode))
                returned.clear()
                for reg, value in ((UC_ARM_REG_R0, output + 0x100), (UC_ARM_REG_R1, output + 0x102),
                                   (UC_ARM_REG_R2, 7), (UC_ARM_REG_R3, 11),
                                   (UC_ARM_REG_SP, call_sp), (UC_ARM_REG_LR, stop | 1)):
                    uc.reg_write(reg, value)
                uc.emu_start(0xfe358fe1, base + len(main_data), count=256, timeout=500_000)
                actual = list(struct.unpack('<2H', uc.mem_read(output + 0x100, 4)))
                expected = [7 * geometry['output_u16_words'][4], 11 * geometry['output_u16_words'][5]]
                if errors or returned != [True] or actual != expected or uc.reg_read(UC_ARM_REG_SP) != call_sp:
                    raise RuntimeError('Native coordinate multiplier did not preserve the geometry contract')
                scale_checks.append({'internal_mode': mode, 'supplied_coordinates': [7, 11],
                                     'native_output_coordinates': actual})
            if table_writes != expected_writes:
                raise RuntimeError('A descriptor consumer rewrote a registered pointer')
            consumers = {'getter_checks': getter_checks, 'geometry_reader': '0xfe353f46',
                         'geometry_checks': crop_checks, 'header_pointer_payload_offset': 6,
                         'coordinate_multiplier': '0xfe358fe0', 'coordinate_checks': scale_checks,
                         'metadata_publication_slice': ['0xfe354e88', '0xfe354e98'],
                         'entire_metadata_initializer_executed': False}
    payload = property_data[0x98c68:0x98c68 + 0xee4]
    replay = dump_probe(main_data, geometry_payload=payload)
    connected_replay = dump_probe(main_data, property_record=property_data)
    if connected_replay['cases'] != replay['cases']:
        raise RuntimeError('Native registry lookup changed the dump decisions')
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
            'native_mode_registration': registration,
            'native_descriptor_consumers': consumers,
            'dump_replay': replay, 'connected_dump_replay': connected_replay,
            'higher_level_property_registry_executed': True,
            'property_registry_state_supplied': True, 'property_registry_constructor_executed': False,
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
