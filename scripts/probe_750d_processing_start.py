# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute processing start with extra processing disabled and an optional channel.

Scoped source/runtime copies and supplied state only. No camera, sensor DMA,
device completion or safe frame lease is modeled.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from decrypt_750d_fir import MAIN_SHA256


SOURCE_RANGES = (
    (0xfe8b6514, 0xfe8b655a), (0xfe8b656a, 0xfe8b65e0),
    (0xfe89a6bc, 0xfe89a6d6), (0xfe89b050, 0xfe89b05a),
    (0xfe897cc0, 0xfe897cda), (0xfe89ba56, 0xfe89ba60),
    (0xfe89b6ea, 0xfe89b6f4), (0xfe89b886, 0xfe89b890),
    (0xfe89b866, 0xfe89b870), (0xfe89b548, 0xfe89b552),
    (0xfe89b4c8, 0xfe89b4d0), (0xfe89b046, 0xfe89b050),
    (0xfe895404, 0xfe89541c), (0xfe8d85fc, 0xfe8d8604),
    (0xfe891edc, 0xfe891ee2), (0xfe89248a, 0xfe8924a4),
    (0xfe8d8964, 0xfe8d896c), (0xfe8ddc00, 0xfe8ddc10),
    (0xfe9374da, 0xfe9374ea), (0xfe91ecf6, 0xfe91ed2a),
    (0xfe8435be, 0xfe8435c2), (0xfe843380, 0xfe8435be),
    (0xfe8d6f08, 0xfe8d6f10), (0xfe877a84, 0xfe877aea))


def configuration(data, guards=0, optional_channel=False):
    def word(address):
        return struct.unpack_from('<I', data, address - 0xfe0a0000)[0]
    def channel_register(index):
        return word(word(0xfe753d04) + 0x7e7473e0 + index * 12 + 4)
    state, channel = word(0xfe8b6910), 6
    channel_base = channel_register(channel)
    stores = [(channel_base + 4, 0x20000000), (channel_base, 1)]
    a = word(0xfe89a99c); stores += [(a - 88, 0), (a - 84, 1)]
    stores += [(word(0xfe89b1ac) - 132, 1)]
    a = word(0xfe89809c); stores += [(a + 64, 0), (a + 68, 1)]
    for literal, offset in ((0xfe89be08, 32), (0xfe89ba04, 80), (0xfe89ba04, 176),
                            (0xfe89ba04, 144), (0xfe89b5f4, 32), (0xfe89b5f4, 0),
                            (0xfe89b1ac, -136)):
        stores.append((word(literal) + offset, 1))
    a = word(0xfe8956fc); stores += [(a, 0), (a + 4, 1)]
    stores.append((word(0xfe8d8950), 0))
    a = word(0xfe8b6914); stores += [(a | 28, 1), (a, 0)]
    stores.append((word(0xfe8d8a38), 0))
    a = word(0xfe8b6918); stores += [(a | 28, 1), (a, 0)]
    table = word(0xfe937868)
    for index in (2, 1, 0):
        stores.append((word(table + 0xfcc82368 + index * 40), 1))
    a = word(0xfe91ef1c); stores += [(a - 4, 1), (a + 60, 1), (a + 124, 1)]
    a = word(0xfe843698)
    if not guards:
        stores += [(a, 1), (a - 4, 1), (a - 8, 1), (a + 12, 1), (a + 16, 1)]
    stores += [(a + 28, 0 if guards else 7)]
    a = word(0xfe843630); stores += [(a - 228, 1), (a - 136, 1)]
    stores.append((word(0xfe843680) - 220, 1))
    stores.append((word(0xfe8d7308), 1))
    a, b = word(0xfe877e8c), word(0xfe877e90)
    stores += [(a, 1), (a + 4, 1), (a + 12, 1), (b, 1), (b + 84, 1),
               (b + 92, 1), (b + 96, 1), (b + 156, int(optional_channel)), (b + 160, 1),
               (b + 164, 1), (a - 244, 1)]
    if optional_channel:
        optional_base = channel_register(7)
        stores += [(optional_base + 4, 0x20000000), (optional_base, 1)]
    return state, channel, word(0xfe843690) + 20, stores


def probe(data):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_SP, UC_ARM_REG_LR
    base, delta, shadow, stack, stop = 0xfe0a0000, 0x7e7473e0, 0x200000, 0x10d000, 0x10f000
    ranges = SOURCE_RANGES + ((0xfe86f080, 0xfe86f08a), (0xfe86f890, 0xfe86f894),
        (0xfe86f878, 0xfe86f87c), (0xfe86f08a, 0xfe86f094), (0x8000c426, 0x8000c434),
        (0x8000c454, 0x8000c476), (0x8000c57e, 0x8000c5be),
        (0x80007b7e, 0x80007b88), (0x80007bc4, 0x80007bce))
    cases = []
    for guards, optional_channel in ((0, False), (1, False), (0, True), (1, True)):
        state, channel, guard_base, expected = configuration(data, guards, optional_channel)
        registers = {address for address, _ in configuration(data, 0, True)[3]}
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        rx, rw = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
        uc.mem_map(base, (len(data) + 4095) & ~4095, rx)
        uc.mem_write(base, data)
        for page in (0x80007000, 0x8000c000, 0x8000f000):
            uc.mem_map(page, 4096, rx)
            uc.mem_write(page, data[page + delta - base:page + delta - base + 4096])
        uc.mem_map(0x1d71000, 4096, rx)
        offset = 0x1d71000 + 0xfcc82368 - base
        uc.mem_write(0x1d71000, data[offset:offset + 4096])
        for page, size in ((0x100000, 0xe000), (0x1ac4000, 4096), (0x1ad7000, 0x3000), (shadow, 0x60000)):
            uc.mem_map(page, size, rw)
        for page in sorted({reg & ~4095 for reg in registers}):
            uc.mem_map(page, 4096, rw)
        uc.mem_map(stop, 4096, rx)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def word(address):
            return struct.unpack('<I', uc.mem_read(address, 4))[0]

        put(state + 124, channel)
        put(state + 116, int(optional_channel))
        put(state + 132, 7)
        put(0x1ad81c4 + channel * 4, 0xa5a5a5a5)
        put(0x1ad81c4 + 7 * 4, 0x5a5a5a5a)
        put(0x1ac40a4, shadow)
        for offset in (0, 4, 8):
            put(guard_base + offset, guards)
        errors, reached, stores = [], [], []
        writable = registers | {shadow + (reg & 0x7ffff) for reg in registers} | {0x1ad81c4 + channel * 4, 0x1ad81c4 + 7 * 4}

        def code_guard(emulator, address, size, _):
            if address == stop:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address and address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected processing-start code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if 0xd0000000 <= address < 0xe0000000:
                errors.append(f'Unexpected physical read {address:#x}/{size}')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, value, _):
            if stack - 256 <= address < address + size <= stack:
                return
            if size != 4 or address not in writable:
                errors.append(f'Unexpected processing-start write {address:#x}/{size}')
                emulator.emu_stop()
            if address in registers:
                stores.append((address, value))

        for kind, hook in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                           (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(kind, hook)
        uc.reg_write(UC_ARM_REG_SP, stack)
        uc.reg_write(UC_ARM_REG_LR, stop | 1)
        uc.emu_start(0xfe8b6515, base + len(data), count=4096, timeout=500_000)
        if (errors or reached != [stop] or stores != expected
                or word(0x1ad81c4 + channel * 4)
                or word(0x1ad81c4 + 7 * 4) != (0 if optional_channel else 0x5a5a5a5a)
                or uc.reg_read(UC_ARM_REG_SP) != stack):
            raise RuntimeError(f'Wrong processing start: {errors}/{reached}/{stores}')
        for reg, value in dict(expected).items():
            if word(reg) != value or word(shadow + (reg & 0x7ffff)) != value:
                raise RuntimeError('Processing-start hardware-location/shadow mismatch')
        cases.append({'supplied_channel': channel, 'supplied_three_guard_words': guards,
                      'extra_processing_enabled': False, 'optional_channel_enabled': optional_channel,
                      'supplied_optional_channel': 7,
                      'physical_location_stores': [[hex(a), hex(v)] for a, v in stores]})
    return {'main_code_sha256': MAIN_SHA256, 'passed': True, 'cases': cases,
            'physical_register_reads': False, 'native_calls_stubbed': False,
            'hardware_completion_validated': False, 'camera_binding_enabled': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
