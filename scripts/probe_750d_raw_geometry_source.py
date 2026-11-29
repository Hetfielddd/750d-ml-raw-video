# SPDX-License-Identifier: GPL-2.0-or-later
"""Trace the native HIST parameter producer into the EVF RAW publisher.

Supplies history/profile/manager state, not camera observations. The diagnostic
logger is an explicit execution cut; the following continuation does not consume
its return value. No pixels, hardware registers or filesystem are accessed.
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
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A15, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                   UC_ARM_REG_R2, UC_ARM_REG_R4, UC_ARM_REG_R8,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR)
    base, caller, hist, profile, context = 0xfe0a0000, 0x100000, 0x101000, 0x102000, 0x103000
    stack, stop, published = 0x10d000, 0x10f000, 0x6b31c
    definitions = (
        ('profile_14_bit', 1, 0, 0, (2096, 882, 34, 0)),
        ('profile_16_bit_bank_1', 3, 0, 1, (2096, 524, 34, 1)),
        ('mode_13_not_admitted', 13, 0, 0, (2320, 1558, 34, 0)),
        ('requested_route_mismatch', 1, 1, 0, (2096, 882, 34, 0)),
        ('negative_profile_width', 1, 0, 0, (-1, 882, 34, 0)),
    )
    results = []
    for name, mode, requested_route, bank, fields in definitions:
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        uc.mem_map(base, (len(data) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(base, data)
        for address, size in ((caller, 0xe000), (0x26000, 4096), (0x2b000, 4096),
                              (0x43000, 4096), (0x6b000, 4096)):
            uc.mem_map(address, size, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def words(address, count):
            return list(struct.unpack('<' + 'I' * count, uc.mem_read(address, count * 4)))

        if struct.unpack_from('<I', data, 0xfe2ce9e0 - base)[0] != 0x2b280:
            raise RuntimeError('Unexpected HIST manager global')
        put(0x2b280, hist)
        put(hist + 28, 1)  # Actual classifier FE2CEB68 maps this value to route 0.
        put(hist + 112, profile)
        uc.mem_write(hist + 72, bytes([bank]))
        markers = [0x5c000000 + i * 0x100000 for i in range(8)]
        for i, marker in enumerate(markers):
            put(hist + 40 + i * 4, marker)
        uc.mem_write(profile + 168, struct.pack('<4h', *fields))
        put(context, 7)
        put(context + 12, mode)
        put(context + 56, 1)  # Native direct profile-field extraction branch.
        put(0x26a8c + 52, 7)
        put(0x4353c + 4, context)
        uc.mem_write(stack - 256, b'\xa5' * 256)
        uc.mem_write(caller + 104, b'\xcc' * 36)
        ranges = ((0xfe2ce954, 0xfe2ce97c), (0xfe2ce97c, 0xfe2ce9dc),
                  (0xfe2cea70, 0xfe2cea7c), (0xfe2ceb68, 0xfe2ceb72),
                  (0xfe2ce600, 0xfe2ce618), (0xfe2ce68e, 0xfe2ce6ba),
                  (0xfe2ce6c8, 0xfe2ce6dc), (0xfe3161e0, 0xfe3161fa),
                  (0xfe418808, 0xfe41882e), (0xfe418836, 0xfe418838),
                  (0xfe418a64, 0xfe418a7c), (0xfe418a8e, 0xfe418a92),
                  (0xfe2b9154, 0xfe2b9160), (0xfe2b9256, 0xfe2b9258),
                  (0xfe2b9280, 0xfe2b92ae), (0xfe309f14, 0xfe309fae))
        reached, errors, field_reads = [], [], []
        boundary = stop

        def code_guard(emulator, address, size, _):
            if address == boundary:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address < address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected producer code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if profile <= address < profile + 256:
                field_reads.append(address - profile)
            if 0xd0000000 <= address < 0xe0000000:
                errors.append(f'Unexpected physical read {address:#x}')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, _value, _):
            if not any(lo <= address < address + size <= hi for lo, hi in
                       ((stack - 256, stack + 0x130), (caller + 104, caller + 140),
                        (published + 0x54, published + 0x124))):
                errors.append(f'Unexpected producer write {address:#x}/{size}')
                emulator.emu_stop()

        for kind, hook in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                           (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(kind, hook)

        def run(entry, target):
            nonlocal boundary
            boundary = target
            reached.clear()
            uc.emu_start(entry | 1, base + len(data), count=1024, timeout=500_000)
            if errors or reached != [target]:
                raise RuntimeError(f'{name}: incomplete producer stage {errors}/{reached}')

        for reg, value in ((UC_ARM_REG_R0, caller + 104), (UC_ARM_REG_R1, requested_route),
                           (UC_ARM_REG_R2, 7), (UC_ARM_REG_R4, caller),
                           (UC_ARM_REG_SP, stack), (UC_ARM_REG_LR, stop | 1)):
            uc.reg_write(reg, value)
        run(0xfe2ce954, 0xfe3ce0fc)
        # Explicit logger cut, retaining the actual producer's frame/registers.
        # The next instruction sets R0 itself; no logger return is manufactured.
        run(0xfe2ce97c, stop)
        admitted = requested_route == 0 and mode != 13
        expected = [0] + [0xcccccccc] * 8
        if requested_route == 0:
            expected[1:5] = ([fields[i] & 0xffffffff for i in (2, 3, 0, 1)]
                             if admitted else [0xa5a5a5a5] * 4)
        if admitted:
            expected[0] = 1
            expected[5:] = [markers[bank + i * 2] for i in range(4)]
        produced = words(caller + 104, 9)
        if (produced != expected or uc.reg_read(UC_ARM_REG_SP) != stack
                or uc.reg_read(UC_ARM_REG_R4) != caller):
            raise RuntimeError(f'{name}: wrong native producer output {produced}/{expected}')
        expected_reads = [168, 170, 172, 174] if admitted else []
        if field_reads != expected_reads:
            raise RuntimeError('Wrong profile read provenance')
        # Actual caller continuation selects or bypasses the RAW field copy.
        uc.reg_write(UC_ARM_REG_R8, 0)
        run(0xfe2b9154, 0xfe2b92ae)
        if admitted:
            if words(stack + 0xec, 8) != produced[1:]:
                raise RuntimeError('EVF did not copy the native produced RAW fields')
        elif words(stack + 0xfc, 1) != [0]:
            raise RuntimeError('EVF did not clear the downstream route word')
        uc.reg_write(UC_ARM_REG_R0, stack + 0xc0)
        uc.reg_write(UC_ARM_REG_LR, stop | 1)
        run(0xfe309f14, stop)
        published_fields = words(published + 0x74 + 124, 8)
        if admitted and published_fields != produced[1:]:
            raise RuntimeError('Publisher changed the produced geometry fields')
        if not admitted and published_fields[4] != 0:
            raise RuntimeError('Publisher did not preserve the disabled route')
        results.append({'case': name, 'supplied_context_mode': mode,
                        'requested_route': requested_route, 'supplied_bank': bank,
                        'supplied_signed_profile_fields': list(fields),
                        'profile_offsets_read': field_reads, 'native_admitted': admitted,
                        'produced_u32_words': produced, 'published_u32_words': published_fields})
    return {'passed': True, 'main_code_sha256': MAIN_SHA256, 'cases': results,
            'scalar_cpu_model': 'Cortex-A15 (integer division support; not a camera emulator)',
            'producer': '0xfe2ce954', 'geometry_provider': '0xfe2ce600',
            'profile_extractor': '0xfe3161e0', 'logger_executed': False,
            'logger_cut': True, 'profile_and_history_state_supplied': True,
            'original_property_to_profile_binding_validated': False,
            'mode_12_special_branch_executed': False, 'pixels_or_lease_validated': False,
            'camera_binding_enabled': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
