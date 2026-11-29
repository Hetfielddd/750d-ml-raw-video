# SPDX-License-Identifier: GPL-2.0-or-later
"""Trace native lv_raw_dump source and byte-count decisions before file writing.

The default replay cuts property retrieval and filename formatting. With an
identified property record, the native property service executes through a
supplied registry; formatting remains a cut. No success return is supplied.
No filesystem access, pixel memory, completion or source lease is modeled.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from decrypt_750d_fir import MAIN_SHA256


GEOMETRY_OFFSETS = {0: 92, 1: 124, 2: 156, 3: 188, 4: 220, 5: 252,
                    6: 284, 7: 316, 10: 408, 12: 440, 13: 344, 14: 472}
PROPERTY_SHA256 = '5b10b12e4830d567d3df5c771aab60e92f0d79df119661baaba937d9732e8575'


def probe(data, *, geometry_payload=None, property_record=None):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    if property_record is not None:
        if (len(property_record) != 0x15b6b0
                or hashlib.sha256(property_record).hexdigest() != PROPERTY_SHA256):
            raise ValueError('Expected the identified 750D 1.1.0 property record')
        if geometry_payload is not None:
            raise ValueError('Select a supplied payload or native property lookup, not both')
        geometry_payload = property_record[0x98c68:0x99b4c]
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                   UC_ARM_REG_R2, UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR)
    base, stack, stop = 0xfe0a0000, 0x10d000, 0x10f000
    evf, raw, manager = 0x26b94, 0x2af78, 0x26a8c
    argument, properties, current = 0x100000, 0x104000, 0x106000
    table = struct.unpack_from('<I', data, 0xfe418940 - base)[0] - 28
    if table != 0x4353c:
        raise RuntimeError('Unexpected native current-context table')
    definitions = [(mode, depth, 0, 0x5c62c000) for mode in (*range(16), 17)
                   for depth in (14, 16, 17)]
    definitions += [(0, 14, 1, 0x5c62c000), (0, 14, 0, 0), (0, 14, 1, 0),
                    (0, 14, 1, 0x1c62c000)]
    cases = []
    for mode, requested_depth, raw_enabled, source in definitions:
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        rx, rw = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
        uc.mem_map(base, (len(data) + 4095) & ~4095, rx)
        uc.mem_write(base, data)
        for page, size in ((0x26000, 4096), (0x2a000, 4096), (0x43000, 4096), (argument, 0xe000)):
            uc.mem_map(page, size, rw)
        uc.mem_map(stop, 4096, rx)
        if property_record is not None:
            uc.mem_map(0xfdcc0000, (len(property_record) + 4095) & ~4095, UC_PROT_READ)
            uc.mem_write(0xfdcc0000, property_record)
            uc.mem_map(0x5000, 4096, rw)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def word(address):
            return struct.unpack('<I', uc.mem_read(address, 4))[0]

        put(argument, requested_depth)
        put(raw + 4, raw_enabled)
        put(manager + 4, 1)  # Native initialization check's real return branch.
        put(manager + 16, 0)
        put(table, current)
        put(current + 12, mode)
        put(evf + 88, source)
        if geometry_payload is None:
            for profile_mode, offset in GEOMETRY_OFFSETS.items():
                width, height = 2048 + profile_mode * 8, 720 + profile_mode * 2
                uc.mem_write(properties + offset, struct.pack('<HH', width, height))
        elif property_record is None:
            if len(geometry_payload) != 0xee4:
                raise ValueError('Expected a complete RAW geometry property payload')
            uc.mem_write(properties, geometry_payload)
        if property_record is not None:
            # Supplied single-entry registry; registry construction/boot is not
            # executed. Native lookup must traverse it and the original package.
            registry, descriptor = 0x505c, 0x108000
            if struct.unpack_from('<I', data, 0xfe4462e0 - base)[0] != registry:
                raise RuntimeError('Unexpected native property registry')
            put(registry + 4, descriptor + 40)
            put(descriptor + 44, registry)
            put(descriptor + 24, 0xfdcc0000)
            put(descriptor + 48, 1)
            put(descriptor + 52, 0)  # Type 0: property ID & 0x1f000000.
        ranges = ((0xfe308fe4, 0xfe309132), (0xfe418752, 0xfe41875e),
                  (0xfe418554, 0xfe41855e), (0xfe4185a0, 0xfe4185a2),
                  (0xfe4187e6, 0xfe4187f0), (0xfe4187fe, 0xfe418808),
                  (0xfe2b804a, 0xfe2b8050))
        if property_record is not None:
            ranges += ((0xfe445edc, 0xfe445fd4), (0xfe446d6a, 0xfe446e56),
                       (0xfe4466a8, 0xfe4466ac), (0xfe44a03a, 0xfe44a05a),
                       (0xfe44a070, 0xfe44a086), (0xfe44a090, 0xfe44a092))
        errors, reached, raw_reads, property_entries = [], [], [], []
        boundaries = ()

        def code_guard(emulator, address, size, _):
            if property_record is not None and address in (0xfe446d6a, 0xfe445edc, 0xfe445f14, 0xfe445f4c):
                property_entries.append(address)
            if address in boundaries:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address and address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected RAW dump code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if raw <= address < raw + 64:
                raw_reads.append(address - raw)
            if 0xd0000000 <= address < 0xe0000000:
                errors.append(f'Unexpected physical read {address:#x}/{size}')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, _value, _):
            if not stack - 256 <= address < address + size <= stack:
                errors.append(f'Unexpected RAW dump write {address:#x}/{size}')
                emulator.emu_stop()

        for kind, hook in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                           (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(kind, hook)

        def run(entry, targets):
            nonlocal boundaries
            boundaries = targets
            reached.clear()
            uc.emu_start(entry | 1, base + len(data),
                         count=20000 if property_record is not None else 256, timeout=500_000)
            if errors or len(reached) != 1:
                raise RuntimeError(f'Incomplete RAW dump slice: {errors}/{reached}')
            return reached[0]

        uc.reg_write(UC_ARM_REG_R0, argument)
        uc.reg_write(UC_ARM_REG_SP, stack)
        uc.reg_write(UC_ARM_REG_LR, stop | 1)
        if property_record is None:
            run(0xfe308fe4, (0xfe446d6a,))
            property_sp = uc.reg_read(UC_ARM_REG_SP)
            if ([uc.reg_read(reg) for reg in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
                    != [0x30039, property_sp + 4, property_sp]):
                raise RuntimeError('Wrong native property request')
            # Explicit service cut in the synthetic/payload-only variants.
            put(property_sp + 4, properties)
            run(0xfe309038, (0xfe465476,))
        else:
            run(0xfe308fe4, (0xfe465476,))
            property_sp = uc.reg_read(UC_ARM_REG_SP)
            if (word(property_sp + 4), word(property_sp)) != (0xfdd58c68, 0xee4):
                raise RuntimeError('Dump did not receive the original native property outputs')
            if property_entries != [0xfe446d6a, 0xfe445edc, 0xfe445f14, 0xfe445f4c]:
                raise RuntimeError('Dump did not execute the complete native property lookup chain')
        depth = 16 if requested_depth == 16 else 14
        expected_format = 0xfe30936c if depth == 16 else 0xfe309378
        if (uc.reg_read(UC_ARM_REG_R4) != depth
                or uc.reg_read(UC_ARM_REG_R1) != expected_format
                or uc.reg_read(UC_ARM_REG_R2) != source):
            raise RuntimeError('Wrong native dump depth/source/format selection')
        # Explicit formatting cut. No filename is manufactured or written.
        target = run(0xfe309056, (0xfe308f9c, stop))
        if mode in GEOMETRY_OFFSETS:
            width, height = ((2048 + mode * 8, 720 + mode * 2)
                             if geometry_payload is None else
                             struct.unpack_from('<HH', geometry_payload, GEOMETRY_OFFSETS[mode]))
            count = width * height * depth // 8
            if target != 0xfe308f9c or [uc.reg_read(reg) for reg in (UC_ARM_REG_R1, UC_ARM_REG_R2)] != [source, count]:
                raise RuntimeError('Wrong native RAW file-write request')
            request = {'source': hex(source), 'byte_count': count,
                       'supplied_width': width, 'supplied_height': height,
                       'property_geometry_offset': GEOMETRY_OFFSETS[mode]}
        else:
            if target != stop or uc.reg_read(UC_ARM_REG_R0) or uc.reg_read(UC_ARM_REG_SP) != stack:
                raise RuntimeError('Unsupported dump mode did not return zero')
            request = None
        if raw_reads != [16] or word(raw + 4) != raw_enabled:
            raise RuntimeError('Unexpected RAW enable/state dependency')
        cases.append({'supplied_mode': mode, 'requested_depth': requested_depth,
                      'selected_depth': depth, 'supplied_raw_enable_word': raw_enabled,
                      'raw_state_offsets_read': raw_reads, 'write_request': request})
    return {'main_code_sha256': MAIN_SHA256, 'passed': True, 'cases': cases,
            'property_service_executed': property_record is not None, 'filename_formatting_executed': False,
            'file_writer_executed': False, 'native_calls_stubbed': False,
            'physical_register_reads': False, 'dual_cached_buffer_mode_16_tested': False,
            'pixels_or_buffer_lease_validated': False, 'camera_binding_enabled': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
