# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute native copy semaphore fast paths with supplied kernel objects.

Scoped kernel imports and synthetic semaphore/task state are not a booted OS.
Blocked waits stop before queue/scheduler code; no OS result is fabricated.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256


def probe(data, *, context_lifecycle=False, cache_operands=False):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    if context_lifecycle and cache_operands:
        raise ValueError('Select one copy replay mode at a time')
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                   UC_ARM_REG_R4, UC_ARM_REG_R5,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR,
                                   UC_ARM_REG_CPSR)
    base, stack, stop = 0xfe0a0000, 0x10d000, 0x10f000
    table, task = 0x103000, 0x102000
    handle = (7 << 17) | 2  # Upper wrapper: even tagged handle; generation 7/index 1.
    cases = []
    ranges = ((0xfe3ce08c, 0xfe3ce090), (0xfe3ce0ac, 0xfe3ce0b0),
              (0xfe3cdd6c, 0xfe3cdd76), (0x30b2, 0x315c),
              (0x1bd0, 0x1be0), (0x8000208a, 0x800020f0),
              (0x80003468, 0x8000349a), (0x8000356c, 0x80003608),
              (0x800056dc, 0x800056ec), (0xfe172b84, 0xfe172b9a))

    def put(uc, address, values):
        uc.mem_write(address, struct.pack('<' + 'I' * len(values), *values))

    def word(uc, address):
        return struct.unpack('<I', uc.mem_read(address, 4))[0]

    def make_uc(count, irq_mask=0, context_gate=0):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        uc.mem_map(base, (len(data) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(base, data)
        # Reviewed copy correspondences, not complete boot or scheduler models.
        for runtime, source, size in ((0, 0xfed58b7c, 0x4000),
                                       (0x80000000, 0xfed5c0c8, 0x8000)):
            uc.mem_map(runtime, size, UC_PROT_READ | UC_PROT_EXEC)
            uc.mem_write(runtime, data[source - base:source - base + size])
        for address, size in ((0x4000, 4096), (0x26000, 4096), (0x2a000, 4096),
                              (0x100000, 0xe000)):
            uc.mem_map(address, size, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
        put(uc, 0x467c, [1])  # Supplied table capacity.
        put(uc, 0x2615c, [table])
        put(uc, table, [0, 0, count, 1, 0, 7 | (2 << 16)])
        put(uc, 0x44f4, [task])
        put(uc, 0x44f8, [context_gate])
        uc.reg_write(UC_ARM_REG_CPSR, 0x13 | irq_mask)
        return uc

    def run(uc, entry, supplied_handle=handle, timeout=0, extra_ranges=(),
            extra_writable=(), boundaries=(stop, 0x80000960, 0x1e0c),
            extra_registers=(), reset_context=True, local_stack=stack, budget=256):
        reached, errors, trace = [], [], []
        initial_irq_mask = uc.reg_read(UC_ARM_REG_CPSR) & 0x80

        def code_guard(emulator, address, size, _):
            if address in boundaries:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address and address + size <= hi
                         for lo, hi in ranges + extra_ranges):
                errors.append(f'Unexpected synchronization code: {address:#x}')
                emulator.emu_stop()
            if address in (0x8000208a, 0x800020b2):
                trace.append({'entry': hex(address),
                              'handle': hex(emulator.reg_read(UC_ARM_REG_R0)),
                              'timeout_pointer': hex(emulator.reg_read(UC_ARM_REG_R1))})

        def write_guard(emulator, access, address, size, value, _):
            allowed = ((stack - 1024, stack), (local_stack - 256, local_stack),
                       (table + 8, table + 12),
                       (task + 20, task + 24), (task + 77, task + 78)) + extra_writable
            if not any(lo <= address and address + size <= hi for lo, hi in allowed):
                errors.append(f'Unexpected synchronization write: {address:#x}/{size}')
                emulator.emu_stop()

        hooks = [uc.hook_add(UC_HOOK_CODE, code_guard),
                 uc.hook_add(UC_HOOK_MEM_WRITE, write_guard)]
        if reset_context:
            uc.reg_write(UC_ARM_REG_R0, supplied_handle)
            uc.reg_write(UC_ARM_REG_R1, timeout)
            uc.reg_write(UC_ARM_REG_SP, local_stack)
            uc.reg_write(UC_ARM_REG_LR, stop | 1)
        for register, value in extra_registers:
            uc.reg_write(register, value)
        try:
            uc.emu_start(entry, base + len(data), count=budget, timeout=500_000)
        finally:
            for hook in hooks:
                uc.hook_del(hook)
        if errors or len(reached) != 1:
            raise RuntimeError(f'Invalid synchronization stage: {errors}/{reached}')
        if reached == [stop] and (uc.reg_read(UC_ARM_REG_SP) != local_stack
                                 or uc.reg_read(UC_ARM_REG_CPSR) & 0x80 != initial_irq_mask):
            raise RuntimeError('Synchronization did not restore stack/IRQ mask')
        return reached[0], trace

    wrapper_ranges = ((0xfe133acc, 0xfe133ad0), (0xfe133b22, 0xfe133bdc),
                      (0xfe133bdc, 0xfe133dc0), (0xfe133df8, 0xfe133eec),
                      (0xfe1826de, 0xfe182826), (0xfe175500, 0xfe175564),
                      (0xfe3ce0f4, 0xfe3ce0f8), (0xfe3cda0c, 0xfe3cda14),
                      (0x800072c0, 0x80007314), (0xfe22ccde, 0xfe22cce4))

    if cache_operands:
        from unicorn import UC_HOOK_MEM_READ
        boundaries = {0xfe555b46: (UC_ARM_REG_R0, 'clean_mva'),
                      0xfe555b68: (UC_ARM_REG_R2, 'clean_set_way'),
                      0xfe555b94: (UC_ARM_REG_R0, 'clean_invalidate_mva'),
                      0xfe555bbc: (UC_ARM_REG_R2, 'clean_invalidate_set_way')}
        for label, source, destination, size, incoming_masks in (
                ('below_threshold', 0x5c62c000, 0x5e000000, 0x3fff, 0),
                ('threshold', 0x5c62c000, 0x5e000000, 0x4000, 0),
                ('frame_sized_masked', 0x5c62c000, 0x5e000000, 0x400000, 0xc0),
                ('unaligned_short', 0x5c62c01f, 0x5e00001f, 2, 0)):
            uc = make_uc(1, irq_mask=incoming_masks)
            for address in (0x25000, 0x40000, 0x52000, 0xd6030000):
                uc.mem_map(address, 4096, UC_PROT_READ | UC_PROT_WRITE)
            put(uc, 0x467c, [2])
            put(uc, table + 24, [0, 0, 0, 1, 0, 7 | (2 << 16)])
            put(uc, 0x40844, [handle])
            put(uc, 0x40834, [handle + 2])
            put(uc, 0x257a0, [1, 8, 1, 1])
            put(uc, 0xd6030000, [0x10000000])
            put(uc, 0x25774, [0x100000])
            put(uc, 0x100000, [0, 0, 0, 0xffffffff, 8])
            cache_groups, physical_reads = [], []

            def cache_trace(emulator, address, _size, _):
                if address == 0xfe133bac:
                    cache_groups.append({'pointer': emulator.reg_read(UC_ARM_REG_R0),
                                         'bytes': emulator.reg_read(UC_ARM_REG_R1),
                                         'operation': emulator.reg_read(UC_ARM_REG_R2),
                                         'commands': []})

            def cache_read_guard(emulator, _access, address, width, _value, _):
                if 0xd0000000 <= address < 0xe0000000:
                    if (address, width) != (0xd6030000, 4):
                        raise RuntimeError(f'Unexpected cache replay physical read {address:#x}/{width}')
                    physical_reads.append(address)

            uc.hook_add(UC_HOOK_CODE, cache_trace)
            uc.hook_add(UC_HOOK_MEM_READ, cache_read_guard)
            entry, first_call, cuts = 0xfe133eb3, True, 0
            while True:
                reached, _ = run(uc, entry, 0, destination,
                                 extra_registers=((UC_ARM_REG_R2, source), (UC_ARM_REG_R3, size))
                                                  if first_call else (),
                                 reset_context=first_call,
                                 extra_ranges=wrapper_ranges + ((0xfe555b36, 0xfe555bdc),),
                                 extra_writable=((0x52230, 0x5224c), (0xd6030010, 0xd6030028)),
                                 boundaries=tuple(boundaries) + (0xfe133b88, 0x1e0c), budget=2048)
                first_call = False
                if reached == 0xfe133b88:
                    break
                if reached not in boundaries or not cache_groups:
                    raise RuntimeError('Cache replay did not reach its reviewed CP15/start boundary')
                register, operation = boundaries[reached]
                cache_groups[-1]['commands'].append((operation, uc.reg_read(register),
                                                     uc.reg_read(UC_ARM_REG_CPSR) & 0xc0))
                cuts += 1
                if cuts > 1536:
                    raise RuntimeError('Cache replay exceeded bounded CP15 observation count')
                # Do not execute the MCR, emulate its effect or supply a return.
                # Only resume scalar code immediately after this four-byte write.
                entry = (reached + 4) | 1
            if (len(cache_groups) != 3
                    or [(g['pointer'], g['bytes'], g['operation']) for g in cache_groups[:2]]
                       != [(source, size, 0), (destination, size, 1)]
                    or cache_groups[2]['bytes'] != 256 or cache_groups[2]['operation'] != 0
                    or cache_groups[2]['pointer'] & 31
                    or not stack - 1024 <= cache_groups[2]['pointer'] <= stack - 256):
                raise RuntimeError(f'{label}: wrong cache order '
                                   f'{[(hex(g["pointer"]), g["bytes"], g["operation"]) for g in cache_groups]}')
            summaries = []
            for group in cache_groups:
                large = group['bytes'] >= 0x4000
                invalidate = group['operation'] == 1
                expected_operation = 'clean_invalidate' if invalidate else 'clean'
                expected_operation += '_set_way' if large else '_mva'
                operands = ([way | line for way in (0, 0x40000000, 0x80000000, 0xc0000000)
                             for line in range(0, 4096, 32)] if large else
                            list(range(group['pointer'] & ~31, group['pointer'] + group['bytes'], 32)))
                irq_mask = 0x80 if large and invalidate else incoming_masks & 0x80
                if ([(operation, operand) for operation, operand, _ in group['commands']]
                        != [(expected_operation, operand) for operand in operands]
                        or any(masks & 0x80 != irq_mask for _, _, masks in group['commands'])):
                    raise RuntimeError(f'{label}: wrong {expected_operation}: '
                                       f'expected {len(operands)} commands/IRQ mask {irq_mask:#x}; '
                                       f'actual {len(group["commands"])}, '
                                       f'first {group["commands"][:2]}, last {group["commands"][-2:]}')
                summaries.append({'pointer': hex(group['pointer']), 'bytes': group['bytes'],
                                  'operation': expected_operation, 'command_count': len(operands),
                                  'first_operand': hex(operands[0]), 'last_operand': hex(operands[-1]),
                                  'operand_sha256': hashlib.sha256(struct.pack('<' + 'I' * len(operands), *operands)).hexdigest(),
                                  'irq_mask_at_commands': hex(irq_mask),
                                  'observed_irq_fiq_masks_at_commands': sorted({hex(masks) for _, _, masks in group['commands']})})
            if (word(uc, table + 8) != 0 or word(uc, table + 32) != 0
                    or word(uc, 0xd6030014) != source or word(uc, 0xd6030018) != destination
                    or word(uc, 0xd6030010) != size - 1 or word(uc, 0xd6030028) != 0
                    or uc.reg_read(UC_ARM_REG_CPSR) & 0xc0 != incoming_masks
                    or physical_reads != [0xd6030000]):
                raise RuntimeError('Wrong cache-prepared copy payload, mask restoration or hardware cut')
            cases.append({'case': label, 'bytes': size, 'incoming_irq_fiq_masks': hex(incoming_masks),
                          'cache_requests': summaries, 'cp15_writes_observed_but_not_executed': cuts,
                          'stopped_before': '0xfe133b88', 'incoming_masks_restored': True})
        return {'main_code_sha256': MAIN_SHA256, 'passed': True, 'cases': cases,
                'native_calls_stubbed': False, 'cp15_writes_executed': False,
                'cache_maintenance_validated': False, 'camera_binding_enabled': False,
                'primary_live_mapping_validated': False, 'sensor_frame_lease_validated': False,
                'limits': 'Original copy wrapper, native semaphore fast path, classifier '
                          'and cache-dispatch/helper scalar control flow with supplied class8 '
                          'catch-all mapping, kernel objects and passive controller status. '
                          'Each MCR is observed before execution and its four-byte instruction '
                          'is explicitly omitted; only following scalar instructions resume. '
                          'No cache state/effect or successful helper return is injected. '
                          'Native DSB, CPSID and CPSR restoration execute without physical '
                          'interrupt/cache simulation. IRQ masking and incoming mask '
                          'restoration are checked; Cortex-A9 FIQ-bit observations are '
                          'reported, not treated as Cortex-R4 FIQ validation. '
                          'Source/destination markers are unmapped. '
                          'Stops before controller start; no actual MPU map, cache coherence, '
                          'DMA transfer, copied pixels, source ownership or timing is established.'}

    if context_lifecycle:
        from unicorn import UC_HOOK_MEM_READ
        literals = struct.unpack_from('<3I', data, 0xfe0cd1e0 - base)
        if literals != (0x44d0, 0x80000800, 0x44f8):
            raise RuntimeError('Unexpected native IRQ nesting/stack/context literals')
        uc = make_uc(1, irq_mask=0x80)
        for address in (0x25000, 0x40000, 0x52000, 0xd6030000):
            uc.mem_map(address, 4096, UC_PROT_READ | UC_PROT_WRITE)
        put(uc, 0x467c, [2])
        put(uc, table + 24, [0, 0, 0, 1, 0, 7 | (2 << 16)])
        put(uc, 0x40844, [handle])
        put(uc, 0x40834, [handle + 2])
        put(uc, 0x257a0, [1, 8, 1, 1])
        put(uc, 0xd6030000, [0x10000000])
        put(uc, 0x25774, [0x100000])
        put(uc, 0x100000, [0, 0, 0, 0xffffffff, 4])
        physical_reads = []

        def read_guard(emulator, _access, address, size, _value, _):
            if 0xd0000000 <= address < 0xe0000000:
                if (address, size) != (0xd6030000, 4):
                    raise RuntimeError(f'Unexpected copy-context physical read {address:#x}/{size}')
                physical_reads.append(address)

        uc.hook_add(UC_HOOK_MEM_READ, read_guard)
        irq_ranges = ((0xfe0cd138, 0xfe0cd16a), (0xfe0cd19a, 0xfe0cd1b2))
        irq_writable = ((0x44d0, 0x44d4), (0x44f8, 0x44fc))
        untouched_objects = bytes(uc.mem_read(table, 48))
        nesting, flags = [word(uc, 0x44d0)], [word(uc, 0x44f8)]

        def check_irq_stage(entry, boundary, expected_count, expected_flag,
                            *, reset_context=False, local_stack=stack):
            reached, _ = run(uc, entry, reset_context=reset_context, local_stack=local_stack,
                             extra_ranges=irq_ranges, extra_writable=irq_writable,
                             boundaries=(boundary,))
            if (reached != boundary or word(uc, 0x44d0) != expected_count
                    or word(uc, 0x44f8) != expected_flag
                    or bytes(uc.mem_read(table, 48)) != untouched_objects):
                raise RuntimeError('Wrong native IRQ context lifecycle')
            nesting.append(expected_count)
            flags.append(expected_flag)

        # Enter after architectural exception save/CPS, then retain all native
        # writes. Stop before IRQ controller/callback dispatch, not after it.
        check_irq_stage(0xfe0cd139, 0xfe0cd16a, 1, 1, reset_context=True)
        if uc.reg_read(UC_ARM_REG_SP) != 0x80000800 or uc.reg_read(UC_ARM_REG_R5) != stack - 56:
            raise RuntimeError('Wrong native outer IRQ stack selection')
        outer_context = uc.context_save()
        outer_saved_stack = uc.reg_read(UC_ARM_REG_R5)
        request_writes = ((0x52230, 0x5224c), (0xd6030010, 0xd6030028),
                          (table + 32, table + 36), (0x10ac00, 0x10b000))

        def try_copy(label, allowed):
            before = bytes(uc.mem_read(table, 48)), bytes(uc.mem_read(0x52230, 28)), bytes(uc.mem_read(0xd6030000, 64))
            if uc.reg_read(UC_ARM_REG_CPSR) & 0x80 != 0x80:
                raise RuntimeError('Copy-context comparison changed its incoming IRQ mask')
            reached, _ = run(uc, 0xfe133eb3, 0, 0x5e000000, local_stack=0x10b000,
                             extra_registers=((UC_ARM_REG_R2, 0x5c62c000), (UC_ARM_REG_R3, 4096)),
                             extra_ranges=wrapper_ranges, extra_writable=request_writes,
                             boundaries=(0x1e0c, 0xfe133b88), budget=2048)
            if reached != (0xfe133b88 if allowed else 0x1e0c):
                raise RuntimeError('Wrong copy admission for native IRQ context')
            if uc.reg_read(UC_ARM_REG_CPSR) & 0x80 != 0x80:
                raise RuntimeError('Copy-context stage did not preserve its incoming IRQ mask')
            if allowed:
                if (word(uc, table + 8) != 0 or word(uc, table + 32) != 0
                        or [word(uc, 0xd6030010 + offset) for offset in (0, 4, 8)]
                           != [4095, 0x5c62c000, 0x5e000000]
                        or word(uc, 0xd6030028) != 0):
                    raise RuntimeError('Wrong copy preparation after outer IRQ context clear')
            elif before != (bytes(uc.mem_read(table, 48)), bytes(uc.mem_read(0x52230, 28)),
                            bytes(uc.mem_read(0xd6030000, 64))):
                raise RuntimeError('Rejected IRQ-context copy changed objects/controller')
            cases.append({'case': label, 'native_nesting': word(uc, 0x44d0),
                          'native_irq_context_flag': word(uc, 0x44f8),
                          'stopped_before': hex(reached), 'channel_lock_count': word(uc, table + 8),
                          'copy_submission_prepared': allowed, 'controller_start_executed': False})

        try_copy('outer_irq_copy_rejected', False)
        uc.context_restore(outer_context)
        # A supplied distinct stack stands in for the nested architectural
        # entry. The original scalar prefix still increments native nesting.
        check_irq_stage(0xfe0cd139, 0xfe0cd16a, 2, 1,
                        reset_context=True, local_stack=0x10a000)
        if uc.reg_read(UC_ARM_REG_R5) != outer_saved_stack:
            raise RuntimeError('Nested IRQ prefix overwrote outer saved stack')
        check_irq_stage(0xfe0cd19b, 0xfe0cd1cc, 1, 1, local_stack=0x10a000)
        try_copy('nested_irq_exit_copy_still_rejected', False)
        # This declared middle cut omits IRQ dispatch; only CPU registers are
        # restored. Native nesting/flag/object writes remain in the same RAM.
        uc.context_restore(outer_context)
        check_irq_stage(0xfe0cd19b, 0xfe0cd1b2, 0, 0)
        if uc.reg_read(UC_ARM_REG_SP) != outer_saved_stack:
            raise RuntimeError('Outer IRQ exit did not restore its native saved stack')
        try_copy('outer_irq_exit_copy_prepared', True)
        if physical_reads != [0xd6030000] * 3:
            raise RuntimeError('Wrong copy admission controller-read count')
        return {'main_code_sha256': MAIN_SHA256, 'passed': True, 'cases': cases,
                'native_irq_nesting_sequence': nesting, 'native_irq_flag_sequence': flags,
                'native_calls_stubbed': False, 'camera_binding_enabled': False,
                'full_irq_handler_executed': False, 'sensor_frame_lease_validated': False,
                'limits': 'Same-emulator native scalar IRQ prefix/exit slices and public '
                          'copy wrapper. Architectural exception save/CPS, interrupt dispatch, '
                          'callbacks, RFE and scheduling are not executed. Native outer '
                          'prefix selects its saved frame and sets flag; a supplied distinct '
                          'stack admits a nested scalar entry. CPU context restoration omits '
                          'dispatch explicitly and does not restore RAM. Copy invocations '
                          'use separate supplied stacks with the same incoming IRQ mask. '
                          'The two IRQ-flag cases stop before assertion logger with objects '
                          'and controller unchanged. After native outer flag clear the '
                          '4096-byte request reaches, but does not execute, controller start. '
                          'Kernel objects, class4 mapping and controller status in passive '
                          'RAM are supplied; native DSB executes without cache modeling. '
                          'No image buffers, hardware transfer, wakeup, frame/cache ownership '
                          'or safe live hook/copy channel assignment is established.'}

    for irq_mask in (0, 0x80):
        uc = make_uc(1, irq_mask)
        reached, trace = run(uc, 0xfe3ce0ac)
        if (reached != stop or word(uc, table + 8) != 0
                or uc.reg_read(UC_ARM_REG_R0) != 0
                or trace != [{'entry': '0x800020b2', 'handle': hex(handle >> 1),
                              'timeout_pointer': '0x0'}]):
            raise RuntimeError('Wrong native take fast path')
        reached, _ = run(uc, 0xfe3ce08c)
        if reached != stop or word(uc, table + 8) != 1 or uc.reg_read(UC_ARM_REG_R0) != 0:
            raise RuntimeError('Wrong native give fast path')
        cases.append({'case': 'native_take_then_give', 'supplied_irq_mask': irq_mask,
                      'count_sequence': [1, 0, 1], 'irq_mask_restored': True, 'passed': True})

    uc = make_uc(0)
    reached, trace = run(uc, 0xfe3ce0ac)
    if (reached != 0x80000960 or word(uc, table + 8) != 0xffffffff
            or word(uc, task + 20) != table or bytes(uc.mem_read(task + 77, 1)) != b'\x01'
            or trace[0]['timeout_pointer'] != '0x0'):
        raise RuntimeError('Zero timeout did not reach blocking-wait queue boundary')
    cases.append({'case': 'empty_take_zero_timeout', 'stopped_before': '0x80000960',
                  'native_count': '-1', 'timeout_pointer': '0x0', 'passed': True})

    # The upper give path discards the saturated object's inner error result.
    uc = make_uc(1)
    reached, _ = run(uc, 0xfe3ce08c)
    if reached != stop or word(uc, table + 8) != 1 or uc.reg_read(UC_ARM_REG_R0) != 0:
        raise RuntimeError('Wrong full-object give behavior')
    cases.append({'case': 'give_full_binary_object', 'native_result': 0,
                  'count_remains': 1, 'passed': True})

    for label, supplied_handle in (('zero', 0), ('odd', handle | 1),
                                   ('wrong_generation', handle + (1 << 17)),
                                   ('index_out_of_range', handle + 2)):
        uc = make_uc(1)
        reached, _ = run(uc, 0xfe3ce0ac, supplied_handle)
        if reached != 0x1e0c or word(uc, table + 8) != 1:
            raise RuntimeError('Invalid handle was not rejected before object mutation')
        cases.append({'case': 'invalid_take_handle', 'supplied_kind': label,
                      'stopped_before': '0x1e0c', 'passed': True})

    uc = make_uc(1, context_gate=1)
    reached, _ = run(uc, 0xfe3ce0ac)
    if reached != 0x1e0c or word(uc, table + 8) != 1:
        raise RuntimeError('Context gate did not reject null-timeout take')
    cases.append({'case': 'supplied_context_gate', 'global_44f8': 1,
                  'stopped_before': '0x1e0c', 'passed': True})

    for channel in range(4):
        uc = make_uc(0)
        for address in (0x25000, 0x40000, 0x52000, 0xd6030000):
            uc.mem_map(address, 4096, UC_PROT_READ | UC_PROT_WRITE)
        state = 0x52230 + channel * 28
        register = 0xd6030030 + channel * 48
        put(uc, state, [1, 1, 5, 3, 9, 0x101020, 0x101060])
        put(uc, register, [8])
        put(uc, 0x40834 + channel * 4, [handle])
        reached, _ = run(uc, 0xfe1339b5, 0x13e + channel * 16,
                         extra_ranges=((0xfe1339b4, 0xfe133a36), (0xfe1826ea, 0xfe182700)),
                         extra_writable=((0x257a4, 0x257a8), (register, register + 4),
                                         (state, state + 4), (state + 20, state + 28)))
        if (reached != stop or word(uc, table + 8) != 1
                or word(uc, 0x257a4) != 8 or word(uc, state) != 0):
            raise RuntimeError('Actual copy IRQ did not give supplied completion object')
        reached, _ = run(uc, 0xfe3ce0ac)
        if reached != stop or word(uc, table + 8) != 0:
            raise RuntimeError('Native take did not consume native IRQ signal')
        cases.append({'case': 'actual_irq_to_native_signal_then_take', 'channel': channel,
                      'supplied_status': 8, 'count_sequence': [0, 1, 0], 'passed': True})

    for channel in range(4):
        uc = make_uc(0)
        for address in (0x25000, 0x40000, 0x52000, 0xd6030000):
            uc.mem_map(address, 4096, UC_PROT_READ | UC_PROT_WRITE)
        state = 0x52230 + channel * 28
        register = 0xd6030030 + channel * 48
        slot = 0x40854 + channel * 8
        callback, argument = stop + 0x100, 0xabcdef00 + channel
        put(uc, state, [1, 1, 5, 3, 9, 0x101020, 0x101060])
        put(uc, register, [8])
        put(uc, 0x40844 + channel * 4, [handle])
        put(uc, slot, [callback | 1, argument])
        reached, _ = run(uc, 0xfe1339b5, 0x13e + channel * 16,
                         extra_ranges=((0xfe1339b4, 0xfe133a36), (0xfe1826ea, 0xfe182700)),
                         extra_writable=((0x257a4, 0x257a8), (register, register + 4),
                                         (state, state + 4), (state + 20, state + 28),
                                         (slot, slot + 8)), boundaries=(callback, 0x1e0c))
        if (reached != callback or uc.reg_read(UC_ARM_REG_R0) != argument
                or uc.reg_read(UC_ARM_REG_SP) != stack or word(uc, table + 8) != 1
                or word(uc, slot) != 0 or word(uc, slot + 4) != 0):
            raise RuntimeError('Wrong uninterrupted native IRQ unlock/callback path')
        cases.append({'case': 'actual_irq_native_unlock_to_callback_boundary', 'channel': channel,
                      'lock_count_sequence': [0, 1], 'callback_argument_preserved': True,
                      'callback_executed': False, 'passed': True})

    for scenario in ('zero_size', 'irq_status_8', 'irq_status_1', 'missing_signal', 'stale_signal'):
        uc = make_uc(1)
        for address in (0x25000, 0x40000, 0x52000, 0xd6030000):
            uc.mem_map(address, 4096, UC_PROT_READ | UC_PROT_WRITE)
        # Two synthetic binary objects: channel lock and completion signal.
        put(uc, 0x467c, [2])
        put(uc, table + 24, [0, 0, int(scenario == 'stale_signal'), 1, 0, 7 | (2 << 16)])
        completion_handle = handle + 2
        put(uc, 0x40844, [handle])
        put(uc, 0x40834, [completion_handle])
        put(uc, 0x257a0, [1, 8, 1, 1])
        put(uc, 0xd6030000, [0x10000000])
        put(uc, 0x25774, [0x100000])
        put(uc, 0x100000, [0, 0, 0, 0xffffffff, 4])
        size = 0 if scenario == 'zero_size' else 4096
        # Source/destination remain unmapped. Source reads and copying are absent.
        writable = ((0x52230, 0x5224c), (0xd6030010, 0xd6030028),
                    (table + 32, table + 36))
        reached, _ = run(uc, 0xfe133eb3, 0, 0x5e000000,
                         extra_registers=((UC_ARM_REG_R2, 0x5c62c000), (UC_ARM_REG_R3, size)),
                         extra_ranges=wrapper_ranges, extra_writable=writable,
                         boundaries=(stop, 0xfe133b88, 0x80000960, 0x1e0c), budget=2048)
        if size == 0:
            if (reached != stop or uc.reg_read(UC_ARM_REG_R0) != 0
                    or word(uc, table + 8) != 1 or word(uc, table + 32) != 0
                    or bytes(uc.mem_read(0xd6030010, 28)) != bytes(28)):
                raise RuntimeError('Zero-size wrapper did not skip controller submission')
            cases.append({'case': 'native_wrapper_zero_size', 'native_result': 0,
                          'submission_skipped': True, 'passed': True})
            continue
        if (reached != 0xfe133b88 or word(uc, table + 8) != 0
                or word(uc, 0xd6030014) != 0x5c62c000
                or word(uc, 0xd6030018) != 0x5e000000
                or word(uc, 0xd6030028) != 0):
            raise RuntimeError('Wrong full-wrapper preparation or source/destination order')
        context = uc.context_save()
        if scenario.startswith('irq_'):
            status = 8 if scenario == 'irq_status_8' else 1
            put(uc, 0xd6030030, [status])  # Supplied event status, not DMA completion.
            reached, _ = run(uc, 0xfe1339b5, 0x13e, local_stack=0x10b000,
                             extra_ranges=((0xfe1339b4, 0xfe133a36), (0xfe1826ea, 0xfe182700)),
                             extra_writable=((0x257a4, 0x257a8), (0xd6030030, 0xd6030034),
                                             (0x52230, 0x52234), (0x52244, 0x5224c),
                                             (table + 32, table + 36)))
            if reached != stop or word(uc, table + 32) != 1:
                raise RuntimeError('IRQ did not natively signal the supplied wrapper object')
        # Explicit experiment cut: omit the hardware-start store, restore the
        # saved CPU context and enter its reviewed following instruction.
        # Kernel objects, descriptors, status and other RAM are NOT restored.
        uc.context_restore(context)
        reached, _ = run(uc, 0xfe133b8b, reset_context=False, extra_ranges=wrapper_ranges,
                         extra_writable=writable, budget=2048)
        if scenario == 'missing_signal':
            if (reached != 0x80000960 or word(uc, table + 8) != 0
                    or word(uc, table + 32) != 0xffffffff):
                raise RuntimeError('Wrapper completed without the supplied signal')
            result = 'blocked_before_wait_queue'
        else:
            expected = 1 if scenario == 'irq_status_1' else 0
            if (reached != stop or uc.reg_read(UC_ARM_REG_R0) != expected
                    or word(uc, table + 8) != 1 or word(uc, table + 32) != 0
                    or word(uc, 0xd6030028) != 0):
                raise RuntimeError('Wrong native wrapper completion/result/lock release')
            result = expected
        cases.append({'case': 'native_wrapper_with_explicit_start_cut',
                      'supplied_scenario': scenario, 'native_result': result,
                      'hardware_start_store_omitted': True,
                      'source_register': '0xd6030014', 'destination_register': '0xd6030018',
                      'passed': True})

    for channel in range(4):
        uc = make_uc(0)
        for address in (0x25000, 0x3a000, 0x40000, 0x52000):
            uc.mem_map(address, 4096, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_write(0x52230, b'\xa5' * 112)
        put(uc, 0x44d8, [432])  # Supplied IRQ-enable bound.
        irq = 0x13e + channel * 16
        row = 0x3a3a0 + irq * 8
        reached, _ = run(uc, 0xfe133a39, channel,
                         extra_ranges=((0xfe133a38, 0xfe133ae2), (0xfe1826a8, 0xfe1826d2),
                                       (0xfe3cdf9c, 0xfe3cdfa0), (0x1774, 0x17a2),
                                       (0x1d8c, 0x1d94), (0x1d94, 0x1d9c),
                                       (0xfe22cd80, 0xfe22cda2), (0xfe172b68, 0xfe172b7e),
                                       (0xfe1c1d78, 0xfe1c1d8e)),
                         extra_writable=((0x52230, 0x522a0), (0x257a8, 0x257ac), (row, row + 8)),
                         boundaries=(0xfe1c1d8e, 0x1e0c), budget=512)
        expected_state = struct.pack('<7I', 0, 2, 0, 2, 0, 0, 0) * 4
        if (reached != 0xfe1c1d8e or word(uc, row) != 0xfe133a37
                or word(uc, row + 4) != irq or word(uc, 0x257a8) != 1
                or word(uc, 0x257a0) != 0
                or bytes(uc.mem_read(0x52230, 112)) != expected_state):
            raise RuntimeError('Wrong channel initialization or native IRQ registration')
        cases.append({'case': 'channel_init_to_irq_enable_boundary', 'channel': channel,
                      'native_irq': hex(irq), 'native_table_row': hex(row),
                      'channel_available_mask_still_zero': True,
                      'physical_irq_enable_executed': False, 'passed': True})

    for already_initialized in (False, True):
        uc = make_uc(0)
        uc.mem_map(0x25000, 4096, UC_PROT_READ | UC_PROT_WRITE)
        put(uc, 0x257ac, [int(already_initialized)])
        writable = ((0x257ac, 0x257b0),)
        if not already_initialized:
            uc.mem_map(0xd6030000, 4096, UC_PROT_READ | UC_PROT_WRITE)
            uc.mem_write(0xd6030000, b'\xa5' * 4096)
            writable += ((0xd6030000, 0xd60300c4),)
        reached, _ = run(uc, 0xfe133ae3,
                         extra_ranges=((0xfe133ae2, 0xfe133b22),), extra_writable=writable)
        if reached != stop or word(uc, 0x257ac) != 1:
            raise RuntimeError('Wrong controller initialization guard')
        if not already_initialized:
            expected = bytearray(b'\xa5' * 4096)
            struct.pack_into('<I', expected, 0, 0x10000000)
            for channel in range(4):
                for offset in range(16, 49, 4):
                    struct.pack_into('<I', expected, channel * 48 + offset, 0)
            if bytes(uc.mem_read(0xd6030000, 4096)) != expected:
                raise RuntimeError('Wrong artificial controller initialization writes')
        cases.append({'case': 'controller_init', 'supplied_already_initialized': already_initialized,
                      'controller_is_artificial_ram': not already_initialized, 'passed': True})

    uc = make_uc(0)
    uc.mem_map(0x5000, 4096, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_write(0x5028, b'\xa5' * 64)
    reached, _ = run(uc, 0xfe0cdeb5, extra_registers=((UC_ARM_REG_R4, 0x11223344),),
                     extra_ranges=((0xfe0cdeb4, 0xfe0cdec2), (0xfe448aac, 0xfe448acc)),
                     extra_writable=((0x5028, 0x5068), (stack, stack + 4)),
                     boundaries=(0xfe3ce0b4,))
    if reached != 0xfe3ce0b4 or word(uc, 0x5050) != 0:
        raise RuntimeError('Native property initialization did not select channel zero')
    put(uc, 0x104018, [0x5e000000])
    reached, _ = run(uc, 0xfe4466ef, 4096,
                     extra_registers=((UC_ARM_REG_R4, 0x104000), (UC_ARM_REG_R5, 0x5c62c000)),
                     extra_ranges=((0xfe4466ee, 0xfe4466fc),), boundaries=(0xfe133eb2,))
    if (reached != 0xfe133eb2 or [uc.reg_read(r) for r in
            (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
            != [0, 0x5e000000, 0x5c62c000, 4096]):
        raise RuntimeError('Wrong property caller arguments or initialized channel')
    cases.append({'case': 'property_init_and_separate_copy_caller',
                  'native_selected_channel': 0, 'camera_property_path_executed_fully': False,
                  'camera_channel_zero_exclusive': False, 'passed': True})

    return {'main_code_sha256': MAIN_SHA256, 'passed': True, 'cases': cases,
            'native_calls_stubbed': False, 'native_semaphore_fast_paths_executed': True,
            'scheduler_or_wait_queue_executed': False,
            'hardware_irq_delivery_or_dma_executed': False, 'camera_binding_enabled': False,
            'limits': 'Artificial kernel object table, generation-tagged handles, current task, '
                      'context globals, controller RAM and directly invoked IRQs. Scoped '
                      'primary low/high kernel imports, not full boot or a running OS. '
                      'Native CPSR save/mask/restore executes in the emulator only. '
                      'Empty wait stops before queue/scheduler; assertion paths stop before '
                      'logger. Wrapper sequences explicitly omit the hardware-start store '
                      'and restore a saved CPU context after an independently invoked IRQ; '
                      'RAM retains native effects. Classifier flag4 is supplied and native '
                      'DSB executes without a cache/coherence model. No successful OS return '
                      'is fabricated. No scheduling, blocked-task '
                      'wakeup, real completion, cache coherence or source lease established.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    parser.add_argument('--context-lifecycle', action='store_true',
                        help='Connect native IRQ flag lifecycle to actual copy-wrapper admission')
    parser.add_argument('--cache-operands', action='store_true',
                        help='Observe original cache-helper operands across explicit unexecuted MCRs')
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes(), context_lifecycle=args.context_lifecycle,
                           cache_operands=args.cache_operands), indent=2))


if __name__ == '__main__':
    main()
