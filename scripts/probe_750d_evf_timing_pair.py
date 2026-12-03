# SPDX-License-Identifier: GPL-2.0-or-later
"""Trace paired native EVF parameter/readout timing registrations.

Original code and boot tables, supplied mode/profile/object state. IRQ setup,
logging and pre-post helpers are explicit cuts; timing registers are passive RAM.
No DMA, image memory, completed-frame lease or camera execution is modeled.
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
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                   UC_ARM_REG_R4, UC_ARM_REG_R8,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR)
    base, context, driver, mode, profile = 0xfe0a0000, 0x100000, 0x101000, 0x102000, 0x103000
    stack, stop, evf, logger = 0x10d000, 0x10f000, 0x26b94, 0xfe3ce0fc
    arg_regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
    cases = []
    for parameter_line, readout_line in ((160, 700), (700, 600), (128, 523)):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        uc.mem_map(base, (len(data) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(base, data)
        uc.mem_map(context, 0xe000, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
        for page in (0x26000, 0x2b000, 0x30000, 0x6b000, 0xd0007000):
            uc.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def words(address, count=1):
            return list(struct.unpack('<' + 'I' * count, uc.mem_read(address, count * 4)))

        def args():
            return [uc.reg_read(r) for r in arg_regs]

        def require(condition, message):
            if not condition:
                raise RuntimeError(message)

        put(evf + 60, driver)
        put(driver, words(words(0xfe30a278)[0])[0])
        put(driver + 36, mode)
        put(mode + 8, 1)
        put(mode + 12, 2)
        put(0x2b350 + 68, profile)
        uc.mem_write(profile + 340 + 42, struct.pack('<H', parameter_line))
        uc.mem_write(profile + 680 + 42, struct.pack('<H', readout_line))
        put(context + 8, 0x104000)
        init_source, init_destination, init_limit = words(0xfe0a0120, 3)
        require((init_source, init_destination, init_limit) == (0xfed652e8, 0x4000, 0x3a3a0),
                'Unexpected primary boot-data copy')
        for address, size in ((0x30f54, 28), (0x30f9c, 28), (0x30f8c, 12), (0x30fd4, 12)):
            offset = init_source + address - init_destination - base
            uc.mem_write(address, data[offset:offset + size])
        ranges = ((0xfe2b9826, 0xfe2b983e), (0xfe30a1a4, 0xfe30a1f6),
                  (0xfe30a32a, 0xfe30a38e), (0xfe30a248, 0xfe30a24a),
                  (0xfe2d050c, 0xfe2d0544), (0xfe2d0214, 0xfe2d026a),
                  (0xfe2cfcb6, 0xfe2cfd18), (0xfe2a1848, 0xfe2a188e),
                  (0xfe2a18c2, 0xfe2a1908), (0xfe3b309c, 0xfe3b30dc),
                  (0xfe2a182c, 0xfe2a1848), (0xfe2a18a6, 0xfe2a18c2),
                  (0xfe2b830a, 0xfe2b8320), (0xfe2b8336, 0xfe2b834c))
        writable = ((stack - 256, stack + 8), (driver + 12, driver + 20),
                    (0x6b650, 0x6b668), (0x30af8, 0x30b00), (0x30b18, 0x30b20),
                    (0x30f58, 0x30f5c), (0x30fa0, 0x30fa4))
        registers = (0xd0007064, 0xd000705c, 0xd0007060,
                     0xd000713c, 0xd0007134, 0xd0007138)
        writable += tuple((r, r + 4) for r in registers)
        boundary, reached, errors, reads = [stop], [], [], []

        def code_guard(emulator, address, size, _):
            if address == boundary[0]:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address < address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected paired-timing code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if 0xd0000000 <= address < 0xe0000000:
                reads.append(hex(address))
                if address not in registers:
                    errors.append(f'Unexpected device read {address:#x}')
                    emulator.emu_stop()

        def write_guard(emulator, _access, address, size, _value, _):
            if not any(lo <= address < address + size <= hi for lo, hi in writable):
                errors.append(f'Unexpected paired-timing write {address:#x}/{size}')
                emulator.emu_stop()

        for kind, hook in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                           (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(kind, hook)

        def run(start, end=stop, fresh=False):
            boundary[0] = end
            reached.clear()
            if fresh:
                uc.reg_write(UC_ARM_REG_SP, stack)
                uc.reg_write(UC_ARM_REG_LR, stop | 1)
            uc.emu_start(start | 1, 0xffffffff, count=256, timeout=500000)
            require(not errors and reached == [end], f'Paired timing boundary failure: {errors}/{reached}')

        registrations = []
        for slot, site, event, line, hardware_name, irq, irq_callback, resume, settings, callback_slot, post in (
                (0, 0xfe2b9826, 4, parameter_line, 'HEAD2', 32, 0xfe2a182c,
                 0xfe2a1862, 0x30f54, 0x30af8, 0xfe2b830a),
                (1, 0xfe2b9832, 5, max(readout_line, 524), 'HEAD3', 48, 0xfe2a18a6,
                 0xfe2a18dc, 0x30f9c, 0x30afc, 0xfe2b8336)):
            uc.reg_write(UC_ARM_REG_R4, context)
            uc.reg_write(UC_ARM_REG_R8, evf)
            run(site, logger, fresh=True)
            require(args()[3] == line, 'Wrong profile-derived timing threshold')
            run(0xfe2d022a, logger)
            require(args()[3] == slot, 'Native registry did not select the expected free slot')
            require(words(0x6b650 + 12 * slot, 3) == [post | 1, context, line],
                    'Wrong native callback/argument/line publication')
            run(0xfe2cfcce, 0xfe3cdf9c)
            require(args()[1:] == [irq, irq_callback | 1, 0], 'Wrong native IRQ setup request')
            name_offset = args()[0] - base
            require(data[name_offset:name_offset + len(hardware_name) + 1]
                    == hardware_name.encode() + bytes([0]), 'Wrong native timing IRQ name')
            # IRQ setup itself is omitted; its result is not used by this continuation.
            run(resume, 0xfe3b309c)
            require(args()[0] == settings and words(settings + 4) == [line & 0x3fff],
                    'Wrong native register-table timing value')
            run(0xfe3b309c, logger)
            run(0xfe3b30ba, logger)
            run(0xfe3b30ba, logger)
            run(0xfe3b30ba, site + 12)
            require(words(driver + 12 + slot * 4) == [0x6b650 + slot * 12]
                    and words(callback_slot) == [post | 1]
                    and words(callback_slot + 32) == [context]
                    and uc.reg_read(UC_ARM_REG_SP) == stack, 'Paired native registration did not return')
            registrations.append({'event': event, 'registration_site': hex(site),
                                  'native_registry_slot': slot, 'profile_line': line,
                                  'irq_name': hardware_name, 'irq_number': irq,
                                  'irq_callback': hex(irq_callback), 'post_callback': hex(post)})
        require(words(0x6b650, 6) == [0xfe2b830b, context, parameter_line,
                                             0xfe2b8337, context, max(readout_line, 524)],
                'Second registration overwrote the first slot')
        requests = []
        for callback, post_slice, event, ack, register in (
                (0xfe2a182c, 0xfe2b8312, 4, 0x30f8c, 0xd000705c),
                (0xfe2a18a6, 0xfe2b833e, 5, 0x30fd4, 0xd0007134)):
            run(callback, 0xfe3b309c, fresh=True)
            require(args()[0] == ack, 'Wrong native IRQ acknowledgement list')
            put(register, 0)
            run(0xfe3b309c, logger)
            run(0xfe3b30ba, 0xfe54854c)
            require(words(register) == [4] and args()[0] == context, 'Wrong timing callback handoff')
            # Explicit pre-post helper cut, retaining actual callback stack/context.
            run(post_slice, 0xfe3ce01c)
            require(args() == [0x104000, context, event, 0]
                    and words(uc.reg_read(UC_ARM_REG_SP)) == [0], 'Wrong EVF task request')
            requests.append({'event': event, 'payload': 0, 'extra': 0,
                             'frame_pointer_or_identifier_in_request': False})
        require(not reads, 'Timing callbacks unexpectedly sampled a physical register')
        cases.append({'supplied_parameter_line': parameter_line,
                      'supplied_readout_line': readout_line,
                      'registrations': registrations, 'task_requests': requests,
                      'native_registry_preserved_between_registrations': True})
    return {'passed': True, 'main_code_sha256': MAIN_SHA256, 'cases': cases,
            'initial_registry_empty_supplied': True, 'mode_profile_and_objects_supplied': True,
            'kernel_irq_setup_executed': False, 'logger_executed': False,
            'pre_post_helper_executed': False, 'task_enqueue_executed': False,
            'physical_timing_emulated': False, 'registers_are_passive_ram': True,
            'raw_dma_status_or_pixels_validated': False,
            'camera_binding_enabled': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
