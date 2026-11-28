# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute native peer-image descriptor preparation, stopping before transport.

Identifies the initialized-data source used by the SAF command table. Does not
perform image transport, boot the peer, or validate a live memory mapping.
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
                         UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_SP
    base, stack, boundary = 0xfe0a0000, 0x10d000, 0xfe0d83d4
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
    uc.mem_map(base, (len(data) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(base, data)
    uc.mem_map(0x80007000, 4096, UC_PROT_READ | UC_PROT_EXEC)
    offset = 0xfed630c8 - base
    uc.mem_write(0x80007000, data[offset:offset + 4096])
    uc.mem_map(0x100000, 0xe000, UC_PROT_READ | UC_PROT_WRITE)
    uc.reg_write(UC_ARM_REG_SP, stack)
    errors, reached, copied = [], [], []
    ranges = ((0xfe0d8388, boundary), (0xfe3ce0cc, 0xfe3ce0d0),
              (0x800071dc, 0x80007240))

    def code_guard(emulator, address, size, _):
        if address == boundary:
            reached.append(address)
            emulator.emu_stop()
        elif not any(lo <= address and address + size <= hi for lo, hi in ranges):
            errors.append(f'Unexpected descriptor preparation code {address:#x}')
            emulator.emu_stop()
        if address == 0x800071dc:
            copied.append(address)

    def write_guard(emulator, _access, address, size, _value, _):
        if not stack - 128 <= address < address + size <= stack + 48:
            errors.append(f'Unexpected descriptor preparation write {address:#x}/{size}')
            emulator.emu_stop()

    uc.hook_add(UC_HOOK_CODE, code_guard)
    uc.hook_add(UC_HOOK_MEM_WRITE, write_guard)
    uc.emu_start(0xfe0d8389, base + len(data), count=200, timeout=500_000)
    if errors or reached != [boundary] or copied != [0x800071dc] or uc.reg_read(UC_ARM_REG_SP) != stack:
        raise RuntimeError(f'Incomplete peer descriptor preparation: {errors}/{reached}')
    words = struct.unpack('<12I', uc.mem_read(stack, 48))
    segments = [dict(zip(('destination', 'source', 'size'), words[i:i + 3]))
                for i in range(0, 12, 3)]
    expected = {'destination': 0x1ac0000, 'source': 0xfe757300, 'size': 0xb060}
    if segments[2] != expected:
        raise RuntimeError('Unexpected initialized-data segment')
    table_address, table_size = 0x1ac7f20, 24
    segment = segments[2]
    table_source = segment['source'] + table_address - segment['destination']
    if not segment['destination'] <= table_address < table_address + table_size <= segment['destination'] + segment['size']:
        raise RuntimeError('SAF table outside initialized-data segment')
    values = struct.unpack_from('<6I', data, table_source - base)
    if values != (0xd0008090, 0xd0008120, 0xd0037240, 0xd0008be8, 0xd0008c50, 0xd0037244):
        raise RuntimeError('Unexpected SAF command table')
    return {'main_code_sha256': MAIN_SHA256, 'passed': True,
            'native_template_copy_executed': True, 'native_calls_stubbed': False,
            'segments': [{key: hex(value) for key, value in item.items()} for item in segments],
            'saf_table_address': hex(table_address), 'saf_table_source': hex(table_source),
            'saf_command_table': [hex(value) for value in values],
            'stopped_before_transport': True, 'peer_boot_validated': False,
            'camera_binding_enabled': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
