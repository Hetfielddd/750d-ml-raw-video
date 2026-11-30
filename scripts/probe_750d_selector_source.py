# SPDX-License-Identifier: GPL-2.0-or-later
"""Qualify the native source-record publisher before writer-table selection.

All source records and object pointers are fixtures. This establishes a field
contract, not the identity of a live history record or an active camera mode.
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
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A15, UC_ARM_REG_R4,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)
    base, source, obj, stack = 0xfe0a0000, 0x100000, 0x102000, 0x10d000
    published, stop = 0x6b31c, 0x10f000
    definitions = (
        ('row_3', 7, 1, 0, 5, 3),
        ('row_3_other_record_key', 1234, 1, 0, 5, 3),
        ('row_3_secondary_value_1', 7, 1, 1, 5, 3),
        ('row_5_primary_value_0', 7, 0, 0, 5, 5),
        ('row_9_primary_value_2', 7, 2, 0, 5, 9),
        ('hist_like_movie_0_prefix', 7, 0, 3, 5, 5),
        ('hist_like_movie_1_prefix', 7, 0, 1, 6, None),
    )
    cases = []
    for name, key, first, second, third, expected in definitions:
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        uc.mem_map(base, (len(data) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(base, data)
        for runtime, origin in ((0x80006000, 0xfed620c8), (0x80007000, 0xfed630c8)):
            uc.mem_map(runtime, 4096, UC_PROT_READ | UC_PROT_EXEC)
            uc.mem_write(runtime, data[origin - base:origin - base + 4096])
        for address, size in ((source, 0xe000), (0x27000, 4096),
                              (0x2b000, 4096), (0x6b000, 4096)):
            uc.mem_map(address, size, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def words(address, count):
            return list(struct.unpack('<' + 'I' * count, uc.mem_read(address, count * 4)))

        record = [key, first, second, third] + [0x100 + i for i in range(12)]
        uc.mem_write(source, struct.pack('<16I', *record))
        uc.mem_write(source + 64, struct.pack('<3I', 0x701, 0x702, 0x703))
        put(source + 1092, 0x801)
        put(source + 1100, 0x802)
        put(obj + 32, 0)  # Publisher takes the native explicit-zero flag branch.
        put(obj + 36, source)
        put(0x2b324, 19)
        put(0x27258, 0)
        ranges = ((0xfe30a7a2, 0xfe30a7b4), (0xfe309e80, 0xfe309eba),
                  (0xfe3ce0cc, 0xfe3ce0d0), (0x80006ff4, 0x80007314),
                  (0xfe1c6a40, 0xfe1c6a5c), (0xfe2489c0, 0xfe248b26))
        errors, reached, source_reads, selector_reads, calls = [], [], [], [], []
        boundary = set()

        def code_guard(u, address, size, _):
            if address in (0xfe309e80, 0xfe1c6a40, 0xfe2489e2, 0xfe2489c0):
                calls.append(hex(address))
            if address in boundary:
                reached.append(address)
                u.emu_stop()
            elif not any(lo <= address < address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected code {address:#x}')
                u.emu_stop()

        def read_guard(u, _access, address, size, _value, _):
            pc = u.reg_read(UC_ARM_REG_PC)
            if source <= address < source + 1104:
                source_reads.append([address - source, size])
            if 0xfe248a12 <= pc < 0xfe248ae0 and published <= address < published + 84:
                selector_reads.append([address - published, size])
            if 0xd0000000 <= address < 0xe0000000:
                errors.append(f'Physical read {address:#x}')
                u.emu_stop()

        def write_guard(u, _access, address, size, _value, _):
            if not (stack - 256 <= address < address + size <= stack
                    or published <= address < address + size <= published + 84
                    or size == 4 and address in (0x2b324, 0x27258, 0x2725c, 0x27260)):
                errors.append(f'Unexpected write {address:#x}/{size}')
                u.emu_stop()

        for kind, callback in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                               (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(kind, callback)

        def run(entry):
            reached.clear()
            boundary.clear()
            boundary.update((0xfe3ce0fc, 0xfe30a7b4))
            uc.emu_start(entry | 1, base + len(data), count=2048, timeout=500_000)
            if errors or len(reached) != 1:
                raise RuntimeError(f'{name}: incomplete native stage {errors}/{reached}')

        uc.reg_write(UC_ARM_REG_SP, stack)
        uc.reg_write(UC_ARM_REG_LR, stop | 1)
        uc.reg_write(UC_ARM_REG_R4, obj)
        entry, continuations, rejected = 0xfe30a7a2, [], False
        for _ in range(4):
            run(entry)
            if reached == [0xfe30a7b4]:
                break
            continuation = uc.reg_read(UC_ARM_REG_LR) & ~1
            if continuation == 0xfe248afc:
                rejected = True
                break  # Stop before diagnostic logger and subsequent assertion.
            if continuation not in (0xfe248a12, 0xfe248b1e, 0xfe2489d2):
                raise RuntimeError('Unreviewed diagnostic continuation')
            continuations.append(hex(continuation))
            entry = continuation
        expected_publication = record[1:] + [0x701, 0x702, 0x703, 0x801, 0x802, 0]
        if words(published, 21) != expected_publication:
            raise RuntimeError('Native source-record publication mismatch')
        covered = {byte for offset, size in source_reads for byte in range(offset, offset + size)}
        expected_coverage = set(range(4, 76)) | set(range(1092, 1096)) | set(range(1100, 1104))
        if covered != expected_coverage:
            raise RuntimeError('Wrong source-record field provenance')
        expected_reads = [[0, 4]] if first == 2 else [[0, 4], [8, 4]]
        if first == 1:
            expected_reads.append([4, 4])
        if selector_reads != expected_reads:
            raise RuntimeError(f'Wrong native selector field reads {selector_reads}')
        if expected is None:
            if (not rejected or words(0x27258, 1) != [0] or words(0x2b324, 1) != [19]
                    or continuations != ['0xfe248a12']):
                raise RuntimeError('Invalid context unexpectedly published a method table')
        else:
            table = 0xfea559f4 + expected * 72
            if (rejected or reached != [0xfe30a7b4]
                    or words(0x27258, 3) != [table, expected, 0x702]
                    or words(0x2b324, 1) != [expected]
                    or uc.reg_read(UC_ARM_REG_SP) != stack):
                raise RuntimeError('Native context-to-method selection mismatch')
            if continuations != ['0xfe248a12', '0xfe248b1e', '0xfe2489d2']:
                raise RuntimeError('Wrong native logger-cut sequence')
        if calls != ['0xfe309e80', '0xfe1c6a40', '0xfe2489e2'] + (
                ['0xfe2489c0'] if expected is not None else []):
            raise RuntimeError('Wrong native publication/selector call order')
        cases.append({'case': name, 'supplied_record_key': key,
                      'supplied_source_words_at_4_8_12': [first, second, third],
                      'native_published_words': expected_publication,
                      'selector_branch_reads_offset_size': selector_reads,
                      'native_selected_table_row': expected,
                      'stopped_before_invalid_context_diagnostic': rejected,
                      'native_calls_reached': calls,
                      'logger_continuations': continuations, 'passed': True})
    return {'passed': True, 'main_code_sha256': MAIN_SHA256, 'cases': cases,
            'native_context_publisher': '0xfe309e80',
            'native_caller_slice': ['0xfe30a7a2', '0xfe30a7b4'],
            'source_record_and_object_pointers_supplied': True,
            'source_record_live_history_identity_validated': False,
            'selector_words_supplied_directly': False,
            'record_key_excluded_from_publication': True,
            'native_arm_memcpy_executed': True, 'mmio_regions_mapped': False,
            'camera_binding_enabled': False, 'sensor_frame_or_lease_validated': False,
            'limits': 'Synthetic source records, source-object pointer and initial globals. '
                      'Separate native caller slice with reviewed logger cuts. The two '
                      'HIST-like prefixes test an input hypothesis only; no pointer '
                      'identity with a live HIST record is established. No mode-method '
                      'execution, RAW initializer, pixels, completion, cache or hardware.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
