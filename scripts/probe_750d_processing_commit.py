# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the native processing commit with supplied globals and register shadows.

All peripheral locations are passive RAM. Physical reads are rejected; no
device command acceptance, sensor DMA or completed-frame lease is modeled.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256


TARGETS = (0xfe877c80, 0xfe8d6fd6, 0xfe843f4a, 0xfe91eea2, 0xfe8ddc54,
           0xfe8d8990, 0xfe891f4c, 0xfe8d8628, 0xfe891f4c, 0xfe89a850,
           0xfe899746, 0xfe8984bc, 0xfe898a78, 0xfe897fe6, 0xfe897f4e,
           0xfe89b57c, 0xfe89b8ba, 0xfe89b71e, 0xfe89ba8a, 0xfe897f74)
SOURCE_RANGES = (
    (0xfe8b678e, 0xfe8b67e8), (0xfe877c38, 0xfe877c84),
    (0xfe8d6fd6, 0xfe8d6ff0), (0xfe843f4a, 0xfe843f50),
    (0xfe84780c, 0xfe847830), (0xfe91eea2, 0xfe91eec8),
    (0xfe8ddc54, 0xfe8ddc62), (0xfe93753a, 0xfe93754e),
    (0xfe8d8990, 0xfe8d899a), (0xfe891f4c, 0xfe891f56),
    (0xfe8d8628, 0xfe8d8632), (0xfe89a850, 0xfe89a876),
    (0xfe899746, 0xfe899760), (0xfe8984bc, 0xfe8984d4),
    (0xfe898a78, 0xfe898a92), (0xfe897fe6, 0xfe89800c),
    (0xfe897f4e, 0xfe897f9a), (0xfe89b57c, 0xfe89b5a2),
    (0xfe89b8ba, 0xfe89b8e0), (0xfe89b71e, 0xfe89b744),
    (0xfe89ba8a, 0xfe89bab0))


def configuration(data):
    def word(address):
        return struct.unpack_from('<I', data, address - 0xfe0a0000)[0]
    gates = word(0xfe877e98) + 8, word(0xfe847960) + 12
    first = (word(0xfe877e90) - 248, word(0xfe877e90) + 172, word(0xfe877e8c) - 252)
    second = word(0xfe847968) - 8
    conditional = (word(0xfe91ef2c) + 64, word(0xfe89a99c) - 40,
                   word(0xfe8980a0) + 120, word(0xfe89809c) + 24,
                   word(0xfe89b5f4) + 72, word(0xfe89ba04) + 216,
                   word(0xfe89ba04) + 120, word(0xfe89be08) + 76,
                   word(0xfe89809c) + 88)
    # The sequence follows the 20 direct calls/tail call in SOURCE_RANGES[0].
    sequence = [('first', first), ('pulse', word(0xfe8d7308) + 4), ('second', second),
                ('conditional', conditional[0]), ('one', word(0xfe9377e4) - 16),
                ('one', word(0xfe937844) - 16), ('one', word(0xfe8d8a38) + 4),
                ('one', word(0xfe8b6918) | 4), ('one', word(0xfe8d8950) + 4),
                ('one', word(0xfe8b6914) | 4), ('conditional', conditional[1]),
                ('pulse', word(0xfe899794) - 16), ('pulse', word(0xfe8988a4)),
                ('pulse', word(0xfe898ccc) + 24)]
    sequence += [('conditional', reg) for reg in conditional[2:]]
    registers = sorted({reg for kind, value in sequence
                        for reg in (value if kind == 'first' else (value,))})
    return gates, conditional, sequence, registers


def expected_stores(sequence, gate, second_gate, shadow_value):
    stores = []
    for kind, value in sequence:
        if kind == 'first':
            if gate == 1:
                stores += [(reg, level) for level in (0, 1) for reg in value]
        elif kind == 'second':
            if second_gate & 1:
                stores += [(value, 0), (value, second_gate)]
        elif kind == 'pulse' or kind == 'conditional' and shadow_value == 1:
            stores += [(value, 0), (value, 1)]
        elif kind == 'one':
            stores.append((value, 1))
    return stores


def probe(data):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_SP, UC_ARM_REG_LR
    base, delta, shadow, stack, stop = 0xfe0a0000, 0x7e7473e0, 0x200000, 0x10d000, 0x10f000
    gates, conditional, sequence, registers = configuration(data)
    ranges = SOURCE_RANGES + ((0xfe86f080, 0xfe86f08a), (0xfe86f890, 0xfe86f894),
        (0xfe86f7c0, 0xfe86f7c4), (0x8000c426, 0x8000c434),
        (0x8000c454, 0x8000c460), (0x80007b7e, 0x80007b88), (0x80007bc4, 0x80007bce))
    cases = []
    for gate in (0, 1):
        for second_gate in (0, 3):
            for shadow_value in (0, 1, 2, 0xffffffff):
                uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
                uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
                rx, rw = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
                uc.mem_map(base, (len(data) + 4095) & ~4095, rx)
                uc.mem_write(base, data)
                for page in (0x80007000, 0x8000c000):
                    uc.mem_map(page, 4096, rx)
                    uc.mem_write(page, data[page + delta - base:page + delta - base + 4096])
                for page, size in ((0x100000, 0xe000), (0x1ac4000, 8192), (shadow, 0x60000)):
                    uc.mem_map(page, size, rw)
                for page in sorted({reg & ~4095 for reg in registers}):
                    uc.mem_map(page, 4096, rw)
                uc.mem_map(stop, 4096, rx)

                def put(address, value):
                    uc.mem_write(address, struct.pack('<I', value))

                def word(address):
                    return struct.unpack('<I', uc.mem_read(address, 4))[0]

                put(gates[0], gate)
                put(gates[1], second_gate)
                put(0x1ac40a4, shadow)
                for reg in registers:
                    put(reg, 0xdeadbeef)
                for reg in conditional:
                    put(shadow + (reg & 0x7ffff), shadow_value)
                errors, reached, calls, stores = [], [], [], []
                writable = set(registers) | {shadow + (reg & 0x7ffff) for reg in registers}

                def code_guard(emulator, address, size, _):
                    if address == stop:
                        reached.append(address)
                        emulator.emu_stop()
                    elif not any(lo <= address and address + size <= hi for lo, hi in ranges):
                        errors.append(f'Unexpected processing code {address:#x}')
                        emulator.emu_stop()
                    if address in TARGETS:
                        calls.append(address)

                def read_guard(emulator, _access, address, size, _value, _):
                    if 0xd0000000 <= address < 0xe0000000:
                        errors.append(f'Unexpected physical read {address:#x}/{size}')
                        emulator.emu_stop()

                def write_guard(emulator, _access, address, size, value, _):
                    if stack - 128 <= address < address + size <= stack:
                        return
                    if size != 4 or address not in writable:
                        errors.append(f'Unexpected processing write {address:#x}/{size}')
                        emulator.emu_stop()
                    if address in registers:
                        stores.append((address, value))

                for kind, guard in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                                    (UC_HOOK_MEM_WRITE, write_guard)):
                    uc.hook_add(kind, guard)
                uc.reg_write(UC_ARM_REG_SP, stack)
                uc.reg_write(UC_ARM_REG_LR, stop | 1)
                uc.emu_start(0xfe8b678f, base + len(data), count=2048, timeout=500_000)
                expected = expected_stores(sequence, gate, second_gate, shadow_value)
                if errors or reached != [stop] or calls != list(TARGETS) or stores != expected or uc.reg_read(UC_ARM_REG_SP) != stack:
                    raise RuntimeError(f'Wrong processing commit: {errors}/{reached}/{stores}')
                final_writes = dict(expected)
                for reg in registers:
                    if reg in final_writes:
                        if word(reg) != final_writes[reg] or word(shadow + (reg & 0x7ffff)) != final_writes[reg]:
                            raise RuntimeError('Processing hardware-location/shadow mismatch')
                    elif (word(reg) != 0xdeadbeef
                          or word(shadow + (reg & 0x7ffff)) != (shadow_value if reg in conditional else 0)):
                        raise RuntimeError('Skipped processing location changed')
                if word(gates[0]) != gate or word(gates[1]) != second_gate:
                    raise RuntimeError('Processing commit changed its software gates')
                cases.append({'supplied_global_gate': gate, 'supplied_second_gate': second_gate,
                              'supplied_conditional_shadow': hex(shadow_value),
                              'native_call_count': len(calls),
                              'physical_location_stores': [[hex(a), hex(v)] for a, v in stores]})
    return {'main_code_sha256': MAIN_SHA256, 'passed': True, 'cases': cases,
            'physical_register_reads': False, 'physical_register_seed': '0xdeadbeef',
            'native_calls_stubbed': False, 'hardware_completion_validated': False,
            'camera_binding_enabled': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
