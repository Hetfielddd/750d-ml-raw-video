# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute secondary-ring initialization and software index advancement.

Resource storage and admission flags are fixtures. No allocation, IRQ, DMA,
image memory, camera boot or completed-frame ownership is modeled.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256


def probe(data, *, evf_packet=False):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_R0,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR)
    base, resource, stack, stop = 0xfe0a0000, 0x100000, 0x104000, 0x105000
    ring = 0x27130
    cases = []
    for initial_index, busy in ((0, False), (3, False), (0, True), (3, True)):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        uc.mem_map(base, (len(data) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(base, data)
        uc.mem_map(resource, 0x5000, UC_PROT_READ | UC_PROT_WRITE)
        for page in (0x27000, 0x2b000):
            uc.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
        if evf_packet:
            uc.mem_map(0x6b000, 4096, UC_PROT_READ | UC_PROT_WRITE)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def words(address, count=1):
            return list(struct.unpack('<' + 'I' * count, uc.mem_read(address, 4 * count)))

        pointers = [0x5c720000 + i * 0x100000 for i in range(4)]
        masks = [1, 2, 3, 0xffffffff] if busy else [0] * 4
        put(0x2b1e8 + 4, resource)
        uc.mem_write(resource + 220 + 3 * 2, struct.pack('<H', 1))
        put(resource + 244 + 3 * 4, 4)
        uc.mem_write(resource + 3 * 20, struct.pack('<4I', *pointers))
        put(ring, 1)
        put(ring + 24, initial_index)
        uc.mem_write(ring + 40, bytes([0xdb]) * 32)
        uc.mem_write(ring + 72, bytes([0xa5]) * 16)
        uc.reg_write(UC_ARM_REG_SP, stack)
        uc.reg_write(UC_ARM_REG_LR, stop | 1)
        ranges = ((0xfe26d97e, 0xfe26d9e2), (0xfe2054f0, 0xfe205506),
                  (0xfe20551c, 0xfe205540), (0xfe26dad4, 0xfe26daf8),
                  (0xfe26daf8, 0xfe26db18))
        if evf_packet:
            ranges += ((0xfe2b91c8, 0xfe2b91d2), (0xfe2b9278, 0xfe2b927e),
                       (0xfe309f14, 0xfe309fae))
        boundary, reached, errors = [stop], [], []
        packet_calls = []
        stage, reads, writes = ['init'], [], []

        def code_guard(emulator, address, size, _):
            if evf_packet and address in (0xfe26daf8, 0xfe26dad4, 0xfe309f14):
                packet_calls.append(hex(address))
            if address == boundary[0]:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address < address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected secondary-ring code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if stage[0] == 'advance' and ring <= address < ring + 88:
                reads.append([address - ring, size])
            if 0xd0000000 <= address < 0xe0000000:
                errors.append('Unexpected physical read')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, _value, _):
            if stage[0] == 'advance':
                writes.append([address - ring, size])
            if evf_packet and (address == stack + 224 and size == 4
                               or 0x6b31c + 0x54 <= address < address + size <= 0x6b31c + 0x124):
                return
            if (ring <= address < address + size <= ring + 72
                    or resource + 226 <= address < address + size <= resource + 228
                    or stack - 128 <= address < address + size <= stack):
                return
            errors.append(f'Unexpected secondary-ring write {address:#x}/{size}')
            emulator.emu_stop()

        for kind, hook in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                           (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(kind, hook)

        def run(start, end=stop):
            boundary[0] = end
            before = len(reached)
            uc.emu_start(start | 1, 0xffffffff, timeout=500000, count=512)
            if errors or len(reached) != before + 1:
                raise RuntimeError(errors or f'Secondary-ring boundary not reached: {end:#x}')

        run(0xfe26d97e)
        if (words(ring + 32) != [resource + 60]
                or words(ring + 40, 4) != pointers
                or words(ring + 56, 4) != [0] * 4
                or words(ring + 4, 2) != [0, 2]
                or words(ring + 36) != [0xffffffff]
                or words(ring + 24) != [initial_index]
                or struct.unpack('<H', uc.mem_read(resource + 226, 2))[0] != 2
                or uc.reg_read(UC_ARM_REG_SP) != stack):
            raise RuntimeError('Native ring initialization/resource acquisition mismatch')
        # Explicit busy-mask controls, supplied after original initializer clears them.
        uc.mem_write(ring + 56, struct.pack('<4I', *masks))
        sequence = []
        for step in range(6):
            current = (initial_index + step) % 4
            stage[0] = 'get'
            uc.reg_write(UC_ARM_REG_LR, stop | 1)
            run(0xfe26dad4, 0xfe3ce0fc)
            if uc.reg_read(UC_ARM_REG_LR) & ~1 != 0xfe26daee:
                raise RuntimeError('Unreviewed ring logger continuation')
            run(0xfe26daee)
            if uc.reg_read(UC_ARM_REG_R0) != pointers[current]:
                raise RuntimeError('Native ring getter returned the wrong slot')
            stage[0] = 'advance'
            reads.clear()
            writes.clear()
            uc.reg_write(UC_ARM_REG_LR, stop | 1)
            run(0xfe26daf8)
            expected_reads = [[24, 4], [40 + current * 4, 4]]
            expected_writes = [[24, 4], [28, 4]] + ([[24, 4]] if current == 3 else [])
            if (reads != expected_reads or writes != expected_writes
                    or words(ring + 24, 2) != [(current + 1) % 4, pointers[current]]
                    or words(ring + 40, 4) != pointers
                    or words(ring + 56, 4) != masks
                    or uc.reg_read(UC_ARM_REG_SP) != stack
                    or uc.reg_read(UC_ARM_REG_R0) != 0):
                raise RuntimeError('Native ring advancement/trace mismatch')
            sequence.append({'read_index': current, 'returned_pointer': hex(pointers[current]),
                             'next_index': (current + 1) % 4,
                             'saved_previous_pointer': hex(pointers[current]),
                             'advance_ring_reads_offset_size': list(reads),
                             'advance_ring_writes_offset_size': list(writes)})
        evf_sequence = []
        if evf_packet:
            # Earlier packet fields are explicit zero fixtures. Only the secondary
            # pointer is produced by the native caller slices under investigation.
            uc.mem_write(stack + 192, bytes(108))
            for step in range(6):
                old_index = words(ring + 24)[0]
                outputs = []
                for advance_first in (False, True):
                    expected_index = (old_index + int(advance_first)) % 4
                    caller_start, caller_end = ((0xfe2b91c8, 0xfe2b91d2)
                                                if advance_first else (0xfe2b9278, 0xfe2b927e))
                    stage[0] = 'evf_packet'
                    packet_calls.clear()
                    put(stack + 224, 0xdbdbdbdb)
                    uc.reg_write(UC_ARM_REG_SP, stack)
                    run(caller_start, 0xfe3ce0fc)
                    if uc.reg_read(UC_ARM_REG_LR) & ~1 != 0xfe26daee:
                        raise RuntimeError('EVF caller reached an unreviewed ring logger')
                    run(0xfe26daee, caller_end)
                    if (words(stack + 224) != [pointers[expected_index]]
                            or words(ring + 24) != [expected_index]
                            or uc.reg_read(UC_ARM_REG_SP) != stack):
                        raise RuntimeError('Native EVF caller did not store the selected pointer')
                    put(0x6b31c + 0x74 + 112, 0xdbdbdbdb)
                    uc.reg_write(UC_ARM_REG_R0, stack + 192)
                    uc.reg_write(UC_ARM_REG_LR, stop | 1)
                    run(0xfe309f14)
                    expected_calls = (['0xfe26daf8'] if advance_first else [])
                    expected_calls += ['0xfe26dad4', '0xfe309f14']
                    if (packet_calls != expected_calls
                            or words(0x6b31c + 0x74 + 112) != [pointers[expected_index]]
                            or words(ring + 40, 4) != pointers
                            or words(ring + 56, 4) != masks
                            or uc.reg_read(UC_ARM_REG_SP) != stack
                            or advance_first and words(ring + 28) != [pointers[old_index]]):
                        raise RuntimeError('Native EVF ring/publisher order mismatch')
                    outputs.append({'advance_before_get': advance_first,
                                    'caller_slice': [hex(caller_start), hex(caller_end)],
                                    'native_calls_reached': list(packet_calls),
                                    'read_index_after_caller': expected_index,
                                    'packet_secondary_pointer': hex(words(stack + 224)[0]),
                                    'published_secondary_pointer': hex(words(0x6b400)[0]),
                                    'native_frame_restored': True})
                evf_sequence.append({'old_index': old_index,
                                     'old_pointer': hex(pointers[old_index]),
                                     'saved_previous_pointer_after_advance': hex(words(ring + 28)[0]),
                                     'caller_controls': outputs})
        if bytes(uc.mem_read(ring + 72, 16)) != bytes([0xa5]) * 16:
            raise RuntimeError('Secondary-ring outer guard overwritten')
        cases.append({'initial_index_supplied': initial_index,
                      'supplied_post_init_slot_masks': masks,
                      'native_initialized_pointer_slots': [hex(p) for p in pointers],
                      'native_resource_flag_transition': [1, 2],
                      'initializer_preserved_supplied_read_index': True,
                      'getter_and_advance_sequence': sequence,
                      'slot_masks_preserved_and_not_read_by_advance': True})
        if evf_packet:
            cases[-1]['native_evf_packet_sequence'] = evf_sequence
    report = {'passed': True, 'main_code_sha256': MAIN_SHA256, 'cases': cases,
            'initializer': '0xfe26d97e', 'resource_getter': '0xfe2054f0',
            'resource_index': 3, 'ring_getter': '0xfe26dad4',
            'ring_advance': '0xfe26daf8', 'ring_manager': '0x27130',
            'resource_storage_and_flags_supplied': True,
            'native_resource_allocator_executed': False,
            'getter_logger_cut_continuation': '0xfe26daee',
            'logger_executed': False, 'physical_access_executed': False,
            'pixels_or_completed_frame_lease_validated': False,
            'camera_binding_enabled': False}
    if evf_packet:
        report.update({'native_evf_caller_and_publisher_executed': True,
                       'complete_evf_handler_executed': False,
                       'other_packet_fields_zero_supplied': True,
                       'packet_secondary_pointer_supplied_directly': False,
                       'final_configuration_secondary_pointer_supplied_directly': False,
                       'evf_branch_admission_executed': False})
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    parser.add_argument('--evf-packet', action='store_true')
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes(), evf_packet=args.evf_packet), indent=2))


if __name__ == '__main__':
    main()
