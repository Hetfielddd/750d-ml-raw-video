# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the peer timer, native event gate and RAW start slices on passive RAM."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256
from probe_750d_peer_data import probe as peer_data_probe
from probe_750d_processing_commit import (SOURCE_RANGES as COMMIT_RANGES,
    TARGETS as COMMIT_TARGETS, configuration as commit_configuration,
    expected_stores as commit_expected_stores)
from probe_750d_processing_start import (SOURCE_RANGES as START_RANGES,
    configuration as start_configuration)


def probe(data):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    peer_layout = peer_data_probe(data)
    commit_gates, commit_conditional, commit_sequence, commit_registers = commit_configuration(data)
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                         UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_CPSR,
                                   UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR)
    base, delta, app_delta = 0xfe0a0000, 0x7e7473e0, 0xfcc82368
    raw, driver, shadow = 0x1ac2220, 0x1ac1830, 0x200000
    event, descriptor, stack, stop = 0x100000, 0x101000, 0x10d000, 0x10f000
    channel, packing, trigger = 0xd0004100, 0xd0037014, 0xd0008090
    pending_address, gate_mask = 0x5c62c000, 0x8000007f
    preparation_state, preparation_settings = 0x1ad7ba8, 0x1ac388c
    preparation_register = 0xd001a014
    component_state, saf_state = 0x1ac22a4, 0x1ac22d0
    component_registers = (0xd000a100, 0xd000a014, 0xd000a00c)
    ranges = ((0xfe750d04, 0xfe750d16), (0xfe750e1c, 0xfe750e46),
              (0xfe750e46, 0xfe750e4a), (0xfe750e52, 0xfe750e56), (0xfe74f118, 0xfe74f11c),
              (0xfe8395c4 - app_delta, 0xfe839642 - app_delta),
              (0xfe86f858 - app_delta, 0xfe86f85c - app_delta),
              (0xfe86f878 - app_delta, 0xfe86f87c - app_delta),
              (0xfe86f910 - app_delta, 0xfe86f920 - app_delta),
              (0xfe86f7e8 - app_delta, 0xfe86f7ec - app_delta),
              (0xfe86f890 - app_delta, 0xfe86f894 - app_delta),
              (0x8000c5fe, 0x8000c67e), (0x8000c57e, 0x8000c5be),
              (0x8000c426, 0x8000c434), (0x8000c460, 0x8000c476),
              (0x80003d22, 0x80003d2a), (0x80007bc4, 0x80007bce),
              (0x80007b7e, 0x80007b88), (0x44c, 0x470), (0x230, 0x23a),
              (0x80009d8e, 0x80009dd2), (0x80009cee, 0x80009cf0),
              (0xfe74fb9e, 0xfe74fc88), (0xfe749d84, 0xfe749e12),
              (0xfe74bbd4, 0xfe74bc06), (0xfe74bcd4, 0xfe74bcf2),
              (0xfe74bda2, 0xfe74bddc), (0xfe74f9b4, 0xfe74f9b8))
    ranges += tuple((lo - delta, hi - delta) for lo, hi in ranges[-6:])
    ranges += ((0xfe74f434, 0xfe74f438), (0xfe86f080 - app_delta, 0xfe86f08a - app_delta),
               (0xfe8954b8 - app_delta, 0xfe8954c2 - app_delta),
               (0xfe8b7ddc - app_delta, 0xfe8b7eee - app_delta),
               (0xfe8b7eee - app_delta, 0xfe8b7ef2 - app_delta))
    ranges += tuple((lo - app_delta, hi - app_delta) for lo, hi in (
        (0xfe894358, 0xfe894412), (0xfe89452a, 0xfe8945a4),
        (0xfe894652, 0xfe89474c), (0xfe89475c, 0xfe894768),
        (0xfe894970, 0xfe894984), (0xfe89498c, 0xfe8949a0),
        (0xfe8949a8, 0xfe8949bc), (0xfe8949c6, 0xfe8949da)))
    ranges += ((0xfe750e4a, 0xfe750e52), (0xfe74f1e0, 0xfe74f1e4),
               (0xfe74f228, 0xfe74f22c))
    ranges += tuple((lo - app_delta, hi - app_delta) for lo, hi in (
        (0xfe839eae, 0xfe839edc), (0xfe8ef62e, 0xfe8ef638),
        (0xfe8ef544, 0xfe8ef55c), (0xfe83a61a, 0xfe83a632),
        (0xfe83a6d8, 0xfe83a6da)))
    saf_native_ranges = ((0xfe83a61a, 0xfe83a6e2), (0xfe83a0c4, 0xfe83a134),
                         (0xfe8a48cc, 0xfe8a48de), (0xfe8a4994, 0xfe8a499e),
                         (0xfe86f0a8, 0xfe86f0b2), (0xfe86f850, 0xfe86f854),
                         (0xfe897ca8, 0xfe897cc0), (0xfe920660, 0xfe92067a),
                         (0xfe920328, 0xfe920334), (0xfe92036a, 0xfe92038a),
                         (0xfe920590, 0xfe9205a8))
    ranges += tuple((lo - app_delta, hi - app_delta) for lo, hi in saf_native_ranges)
    ranges += ((0x8000c454, 0x8000c4a8), (0x8000c67e, 0x8000c73a))
    ranges += ((0xfe7512a2, 0xfe7512aa), (0xfe74f270, 0xfe74f27a),
               (0xfe83ac54 - app_delta, 0xfe83ac5e - app_delta),
               (0x80009cbc, 0x80009cf0), (0x80009d48, 0x80009d50))
    ranges += ((0xfe750e56, 0xfe750e62), (0xfe74f178, 0xfe74f17c),
               (0xfe839ac8 - app_delta, 0xfe839b14 - app_delta),
               (0xfe752a5c, 0xfe752a8c), (0xfe74f994, 0xfe74f998),
               (0x140c, 0x1470), (0xfe7533cc, 0xfe7533e6),
               (0xfe75340e, 0xfe753410))
    ranges += tuple((lo - app_delta, hi - app_delta) for lo, hi in COMMIT_RANGES)
    ranges += ((0xfe750e62, 0xfe750e66), (0xfe74f40c, 0xfe74f410),
               (0xfe86f7c0 - app_delta, 0xfe86f7c4 - app_delta))
    ranges += tuple((lo - app_delta, hi - app_delta) for lo, hi in START_RANGES)
    ranges += ((0xfe750e66, 0xfe750e72), (0xfe750e86, 0xfe750e8a),
               (0xfe74f3fc, 0xfe74f400), (0xfe751b8c, 0xfe751b96),
               (0xfe751be8, 0xfe751bf4), (0xfe753806, 0xfe753814))
    ranges += ((0xfe86f08a - app_delta, 0xfe86f094 - app_delta),)
    ranges += ((0xfe74f130, 0xfe74f134),
               (0xfe8396b0 - app_delta, 0xfe8396ce - app_delta))

    cases = []
    for timer_enabled, initial_flags, pending, prepare in (
            (False, 0x27f, pending_address, False), (True, 0x200, pending_address, False),
            (True, 0x200, 0, False), (False, gate_mask | 0x200, pending_address, False),
            (True, 0x200, pending_address, True),
            (True, 0x200, pending_address, 2),
            (True, 0x200, pending_address, 3),
            (True, 0x200, pending_address, 4),
            (True, 0x200, pending_address, 5),
            (True, 0x200, pending_address, 6),
            (True, 0x200, pending_address, 7),
            (True, 0x200, pending_address, 8),
            (True, 0x200, pending_address, 9),
            (True, 0x200, pending_address, 10),
            (True, 0x200, pending_address, 11),
            (True, 0x200, pending_address, 12),
            (True, 0x200, pending_address, 13),
            (True, 0x200, pending_address, 14),
            (True, 0x200, pending_address, 15),
            (True, 0x200, pending_address, 16),
            (True, 0x200, pending_address, 17),
            (True, 0x200, pending_address, 18),
            (True, 0x200, pending_address, 19),
            (True, 0x200, pending_address, 20),
            (True, 0x200, pending_address, 21)):
        full_driver = prepare >= 17
        active_preparation = prepare >= 2 and not full_driver
        connected_start = prepare >= 3
        initialized_saf = prepare >= 5
        saf_pending = prepare >= 10 or prepare in (6, 8)
        saf_first_pending = prepare >= 9
        saf_callback_registered = prepare >= 7
        component_pending = prepare == 3
        post_raw = prepare >= 11
        post_component_initialized = prepare >= 12
        post_first_address = 0x5d000000 if prepare >= 15 or prepare in (12, 13) else 0
        post_second_address = 0x5f000000 if prepare >= 15 or prepare in (12, 14) else 0
        post_component_pending = bool(post_first_address)
        processing_commit = prepare >= 15
        commit_gate, commit_second_gate, commit_shadow = ((1, 3, 1) if prepare == 15 else (0, 0, 2))
        start_guards = int(prepare == 18)
        start_optional = prepare == 18
        address_handoff = prepare >= 19
        register_only = prepare == 19
        packet_addresses = ((0x5e000000, 0x5f000000) if prepare == 21 else
                            ((0x5e000000,) if prepare == 20 else ()))
        raw_target = packet_addresses[-1] if packet_addresses else pending
        _, start_channel, start_guard_base, expected_start = start_configuration(data, start_guards, start_optional)
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        rx, rw = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
        uc.mem_map(base, (len(data) + 4095) & ~4095, rx)
        uc.mem_write(base, data)
        pages = ((0, 0xfe744d60), (0x1000, 0xfe745d60)) + tuple((page, page + delta) for page in (
            0x80002000, 0x80003000, 0x80004000, 0x80007000, 0x80008000,
            0x80009000, 0x8000a000, 0x8000c000, 0x8000f000))
        pages += tuple((page, page + app_delta) for page in (0x1bb7000, 0x1bed000))
        if prepare:
            pages += tuple((page, page + app_delta) for page in (
                (0xfe8b7ddc - app_delta) & ~4095, (0xfe8954b8 - app_delta) & ~4095,
                (0xfe86f080 - app_delta) & ~4095))
        if active_preparation:
            pages += tuple((page, page + app_delta) for page in range(
                (0xfe894358 - app_delta) & ~4095,
                ((0xfe8949da - app_delta) & ~4095) + 4096, 4096))
        if connected_start:
            pages += tuple((page, page + app_delta) for page in (
                (0xfe8ef544 - app_delta) & ~4095, (0xfe83a61a - app_delta) & ~4095))
        if initialized_saf:
            existing = {page for page, _ in pages}
            for lo, hi in saf_native_ranges:
                for page in range((lo - app_delta) & ~4095,
                                  ((hi - 1 - app_delta) & ~4095) + 4096, 4096):
                    if page not in existing:
                        pages += ((page, page + app_delta),)
                        existing.add(page)
        if processing_commit:
            existing = {page for page, _ in pages}
            for lo, hi in COMMIT_RANGES:
                for page in range((lo - app_delta) & ~4095,
                                  ((hi - 1 - app_delta) & ~4095) + 4096, 4096):
                    if page not in existing:
                        pages += ((page, page + app_delta),)
                        existing.add(page)
        if full_driver:
            existing = {page for page, _ in pages}
            for lo, hi in START_RANGES:
                for page in range((lo - app_delta) & ~4095,
                                  ((hi - 1 - app_delta) & ~4095) + 4096, 4096):
                    if page not in existing:
                        pages += ((page, page + app_delta),)
                        existing.add(page)
            pages += ((0x1d71000, 0x1d71000 + app_delta),)
        for page, source in pages:
            uc.mem_map(page, 4096, rx)
            uc.mem_write(page, data[source - base:source - base + 4096])
        for page, size in ((event, 0xe000), (0x1ac0000, 0x10000), (0x1ad8000, 4096),
                           (shadow, 0x60000), (channel & ~4095, 4096),
                           (packing & ~4095, 4096), (trigger & ~4095, 4096)):
            uc.mem_map(page, size, rw)
        if prepare:
            uc.mem_map(preparation_state & ~4095, 4096, rw)
            uc.mem_map(preparation_register & ~4095, 4096, rw)
        if active_preparation:
            uc.mem_map(0xd0048000, 4096, rw)
        if connected_start:
            uc.mem_map(0xd000a000, 4096, rw)
        if initialized_saf:
            for page in (0xd0011000, 0xd0045000):
                uc.mem_map(page, 4096, rw)
        if processing_commit:
            all_registers = commit_registers + ([reg for reg, _ in start_configuration(data, 0, True)[3]] if full_driver else [])
            for page in sorted({reg & ~4095 for reg in all_registers}):
                if not any(lo <= page and page + 4095 <= hi for lo, hi, _ in uc.mem_regions()):
                    uc.mem_map(page, 4096, rw)
        if full_driver:
            uc.mem_map(0x1ad9000, 4096, rw)
        uc.mem_map(stop, 4096, rx)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def word(address):
            return struct.unpack('<I', uc.mem_read(address, 4))[0]

        put(raw, 1)
        put(raw + 8, 0x80009d8f)
        put(raw + 28, 1)
        put(raw + 36, pending)
        put(raw + 44, 34)
        put(driver + 4, 0x22)
        put(driver + 40, int(timer_enabled))
        put(driver + 44, 0xe0002)
        put(0x1ac05b8, event)
        put(0x1ac011c, 1)
        put(event + 8, initial_flags)
        put(event + 16, 7)
        put(0x1ac40a4, shadow)
        if processing_commit:
            put(commit_gates[0], commit_gate)
            put(commit_gates[1], commit_second_gate)
            for reg in commit_conditional:
                put(shadow + (reg & 0x7ffff), commit_shadow)
        if full_driver:
            put(preparation_state + 124, start_channel)
            put(preparation_state + 116, int(start_optional))
            put(preparation_state + 132, 7)
            put(0x1ad81c4 + start_channel * 4, 0xa5a5a5a5)
            put(0x1ad81c4 + 7 * 4, 0x5a5a5a5a)
            put(0x1ac1fe0, 0)
            for offset in (0, 4, 8):
                put(start_guard_base + offset, start_guards)
        if post_raw:
            for state in (0x1ac2268, 0x1ac2144, 0x1ac21b8):
                put(state, 0)
            if post_component_initialized:
                for offset, value in ((0, 1), (20, 4), (24, 5),
                                      (28, post_first_address), (32, post_second_address)):
                    put(0x1ac2268 + offset, value)
        if connected_start:
            put(component_state, 1)
            put(component_state + 8, 0x13579bdf if component_pending else 0)
            put(saf_state, int(initialized_saf))
        if initialized_saf:
            put(saf_state + 28, 0x5c000000 if saf_first_pending else 0)
            put(saf_state + 32, 0x5e000000 if saf_pending else 0)
            put(saf_state + 36, 2)
            put(saf_state + 40, 3)
            table_source = int(peer_layout['saf_table_source'], 16)
            uc.mem_write(0x1ac7f20, data[table_source - base:table_source - base + 24])
            put(0x1ad7470 + 24, 112)
            put(0x1ad7470 + 32, 31)
        if active_preparation:
            put(descriptor + 28, 1)
            put(preparation_settings + 68, 1080)
            put(preparation_settings + 72, 2048)
            for offset, value in ((24, 0), (28, 0), (32, 2048), (36, 1080),
                                  (40, 0x101), (44, 0x202), (48, 0x303), (52, 0x404)):
                put(descriptor + 8 + offset, value)
        uc.reg_write(UC_ARM_REG_CPSR, 0x13)
        hardware = (channel, channel + 4, channel + 8, packing, trigger)
        if prepare:
            hardware += (preparation_register,)
        if active_preparation:
            hardware += (0xd0048064, 0xd0048068, 0xd0048024, 0xd0048018)
            hardware += tuple(block + offset for block in (
                0xd0048000, 0xd0048900, 0xd0048a00, 0xd0048b00)
                for offset in (8, 12, 16, 0x80, 0x84, 0x88, 0x8c))
            hardware += (0xd0048918, 0xd0048a18, 0xd0048b18)
        if connected_start:
            hardware += component_registers
        if initialized_saf:
            hardware += tuple(range(0xd0004300, 0xd0004344, 4))
            hardware += (0xd0011030, 0xd0008c00, 0xd0008000, 0xd00452a0, 0xd004528c)
        if saf_first_pending:
            hardware += tuple(range(0xd0004200, 0xd0004244, 4))
            hardware += (0xd0037240, 0xd0037244, 0xd0008d00, 0xd0008510)
        if post_component_pending:
            hardware += (0xd0004408, 0xd0004404, 0xd0004400,
                         0xd0004508, 0xd0004504, 0xd0004500, 0xd0008120, 0xd0037218)
        if processing_commit:
            hardware += tuple(commit_registers)
        if full_driver:
            hardware += tuple(reg for reg, _ in start_configuration(data, 0, True)[3]) + (0xd0037450,)
        allowed = {driver + 4, event + 8, descriptor + 84, raw + 36, 0x1ad81c8,
                   *hardware, *(shadow + (reg & 0x7ffff) for reg in hardware)}
        if prepare:
            allowed |= {preparation_state + 44, preparation_settings + 80}
        if active_preparation:
            allowed |= {preparation_state + offset for offset in (64, 68, 72, 76)}
        if connected_start:
            allowed |= {component_state + 4, component_state + 8}
        if initialized_saf:
            allowed |= {saf_state + 4, saf_state + 28, saf_state + 32,
                        0x1ad81c4 + 3 * 4, 0x1ad81cc}
        if saf_callback_registered:
            allowed |= {saf_state + 12, saf_state + 16}
        if post_component_pending:
            allowed |= {0x1ac2268 + 32, 0x1ad81d4, 0x1ad81d8}
        if full_driver:
            allowed.add(0x1ad81c4 + start_channel * 4)
            allowed.add(0x1ad81c4 + 7 * 4)
        if packet_addresses:
            allowed.add(raw + 44)
        boundary, reached, errors, stores = stop, [], [], []
        copy_calls, copied_templates, commit_calls = [], [], []

        def code_guard(emulator, address, size, _):
            if address + app_delta in COMMIT_TARGETS:
                commit_calls.append(address + app_delta)
            if address == 0x140c:
                copy_calls.append([emulator.reg_read(reg) for reg in
                                   (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)])
            if address == 0xfe752a6e:
                copied_templates.append(bytes(emulator.mem_read(emulator.reg_read(UC_ARM_REG_SP), 48)))
            if address == boundary:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address and address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if 0xd0000000 <= address < 0xe0000000:
                errors.append(f'Unexpected physical register read {address:#x}/{size}')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, value, _):
            if stack - 256 <= address and address + size <= stack:
                return
            if size != 4 or address not in allowed:
                errors.append(f'Unexpected store {address:#x}/{size}')
                emulator.emu_stop()
            if address in hardware or address in (driver + 4, event + 8):
                stores.append((address, value))

        for hook, guard in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                            (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(hook, guard)

        def run(entry, target, *, fresh=True, argument=0, thumb=True):
            nonlocal boundary
            boundary = target
            reached.clear()
            stores.clear()
            if fresh:
                uc.reg_write(UC_ARM_REG_SP, stack)
                uc.reg_write(UC_ARM_REG_LR, stop | 1)
                uc.reg_write(UC_ARM_REG_R0, argument)
            uc.emu_start(entry | int(thumb), base + len(data),
                         count=2048 if post_raw else (1024 if active_preparation else 320), timeout=500_000)
            if errors or reached != [target]:
                raise RuntimeError(f'{entry:#x} failed to reach {target:#x}: {errors}/{reached}')

        publication, priming_stores = [], []
        if register_only:
            uc.reg_write(UC_ARM_REG_R1, 0x5e000000)
            run(0x8000c654, stop, argument=1)
            priming_stores = stores.copy()
            if (priming_stores != [(channel + 8, 0x1e000000)]
                    or word(raw + 36) != pending
                    or word(channel + 8) != 0x1e000000
                    or word(shadow + ((channel + 8) & 0x7ffff)) != 0x1e000000
                    or uc.reg_read(UC_ARM_REG_SP) != stack):
                raise RuntimeError('Wrong native address priming before driver start')
        for index, address in enumerate(packet_addresses):
            packet = 0x102000 + index * 4096
            put(packet, address)
            put(packet + 4, 34)
            uc.reg_write(UC_ARM_REG_R1, 0)
            run(0xfe74f130, stop, argument=packet, thumb=False)
            if (stores or word(raw + 36) != address or word(raw + 44) != 34
                    or uc.reg_read(UC_ARM_REG_SP) != stack):
                raise RuntimeError('Wrong native RAW parameter consumption')
            publication.append(hex(word(raw + 36)))
            # The packet is no longer accessible during the complete driver
            # call. Pixel-buffer validity and ownership are separate matters.
            uc.mem_protect(packet, 4096, 0)
        if saf_callback_registered:
            # Execute only the real registration tail, including its literal,
            # import and native setter. Earlier component registrations are cut.
            run(0xfe7512a2, stop)
            if (word(saf_state + 12) != 0x80009cbd or word(saf_state + 16)
                    or uc.reg_read(UC_ARM_REG_SP) != stack):
                raise RuntimeError('Wrong native SAF callback registration')
        run(0xfe750d04, stop)
        ready_flags = initial_flags | gate_mask if timer_enabled else initial_flags
        timer_stores = stores.copy()
        if (word(event + 8) != ready_flags or word(driver + 4) != 0x22
                or timer_stores != ([(event + 8, ready_flags)] if timer_enabled else [])
                or uc.reg_read(UC_ARM_REG_SP) != stack or uc.reg_read(UC_ARM_REG_CPSR) & 0x80):
            raise RuntimeError('Unexpected timer event update')
        run(0xfe750e1c, 0xfe750e2e if prepare else 0xfe74f434, argument=descriptor)
        preparation_stores = stores.copy()
        if word(descriptor + 84) != 0x22:
            raise RuntimeError('Wrong saved software component mask or start argument')
        if prepare:
            if (word(preparation_state + 44) != int(active_preparation)
                    or word(preparation_settings + 80) != (0x3d if active_preparation else 1)
                    or word(preparation_register) != 0x111
                    or word(shadow + 0x1a014) != 0x111
                    or not active_preparation and preparation_stores != [(preparation_register, 0x111)]
                    or uc.reg_read(UC_ARM_REG_SP) != stack - 16):
                raise RuntimeError('Native preparation branch did not return correctly')
            if active_preparation:
                if [word(preparation_state + offset) for offset in (64, 68, 72, 76)] != [0x101, 0x202, 0x303, 0x404]:
                    raise RuntimeError('Enabled preparation did not retain its four supplied words')
                for block in (0xd0048000, 0xd0048900, 0xd0048a00, 0xd0048b00):
                    if [word(block + offset) for offset in (0x84, 0x80, 0x88, 0x8c)] != [0x7ff0437, 1, 0, 0x43707ff]:
                        raise RuntimeError('Wrong configured processing dimensions or rectangle')
                if len(preparation_stores) != 39 or word(0xd0048024) != 0x1010101:
                    raise RuntimeError('Wrong enabled preparation command sequence')
        elif uc.reg_read(UC_ARM_REG_R0) != descriptor + 8:
            raise RuntimeError('Wrong descriptor preparation argument')
        # Keep the original driver frame throughout. The connected case
        # executes preparation, event gate, other component and SAF return
        # without omitting intervening calls or replacing their results.
        ready = ready_flags & gate_mask == gate_mask
        gate_target = 0xfe750e52 if connected_start else 0xfe74f1e0
        run(0xfe750e2e, gate_target if ready else 0xfe74bddc, fresh=False)
        if ready:
            expected_gate_stores = [(event + 8, ready_flags & ~gate_mask), (driver + 4, 0)]
            if component_pending:
                expected_gate_stores += list(zip(component_registers, (1, 0, 4)))
            if saf_first_pending:
                expected_gate_stores += [(0xd0004240, 0), (0xd000420c, 0),
                                         (0xd0004210, 0x1f0070)]
                expected_gate_stores += [(0xd0004200 + offset, 0) for offset in
                                         (0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 4, 4)]
                expected_gate_stores += [(0xd0004208, 0x1c000000), (0xd0004204, 0x20000000),
                                         (0xd0004200, 1), (0xd0037244, 0),
                                         (0xd0037244, 1), (0xd0037240, 1),
                                         (0xd0008d00, 0), (0xd0008d00, 1),
                                         (0xd0008510, 1)]
            if saf_pending:
                expected_gate_stores += [(0xd0004340, 0), (0xd000430c, 0),
                                         (0xd0004310, 0x1f0070)]
                expected_gate_stores += [(0xd0004300 + offset, 0) for offset in
                                         (0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 4, 4)]
                expected_gate_stores += [(0xd0004308, 0x1e000000), (0xd0004304, 0x20000000),
                                         (0xd0004300, 1), (0xd0011030, 1),
                                         (0xd0008c00, 0), (0xd0008c00, 1),
                                         (0xd0008000, 1), (0xd00452a0, 0),
                                         (0xd00452a0, 1), (0xd004528c, 1)]
            empty_saf_callback = saf_callback_registered and not saf_pending and not saf_first_pending
            if empty_saf_callback:
                expected_gate_stores += [(driver + 4, 0x40), (event + 8, 0x240)]
            if (word(event + 8) != (0x240 if empty_saf_callback else ready_flags & ~gate_mask)
                    or word(driver + 4) != (0x40 if empty_saf_callback else 0)
                    or stores != expected_gate_stores):
                raise RuntimeError('Native start did not consume the event and component masks')
            if connected_start and (word(component_state + 4) != (0x13579bdf if component_pending else 0)
                                    or word(component_state + 8)
                                    or word(saf_state) != int(initialized_saf)):
                raise RuntimeError('Wrong connected component pending-state consumption')
            expected_saf_bits = ((int(not saf_first_pending) | (int(not saf_pending) << 1))
                                 if saf_first_pending or saf_pending else 0)
            if initialized_saf and (word(saf_state + 28) or word(saf_state + 32)
                                    or word(saf_state + 4) != expected_saf_bits):
                raise RuntimeError('Wrong initialized SAF pending/component state')
            gate_stores = stores.copy()
            # Connected cases retain every preceding call; earlier slice
            # cases omit intervening starts. The RAW import is always native.
            run(0xfe750e52, 0xfe750e56, fresh=False)
            expected = ([(channel + 8, raw_target & 0x3fffffff), (channel + 4, 0x20000000),
                         (channel, 1), (packing, 34), (trigger, 1)] if pending
                        else [(driver + 4, 0x10), (event + 8, 0x210)])
            if (stores != expected or word(raw + 36)
                    or uc.reg_read(UC_ARM_REG_SP) != stack - 16
                    or uc.reg_read(UC_ARM_REG_CPSR) & 0x80):
                raise RuntimeError(f'Unexpected RAW start or empty callback stores: {stores}')
            raw_stores = stores.copy()
            if post_raw:
                flags_before_post = word(event + 8), word(driver + 4)
                run(0xfe750e56, 0xfe750e62, fresh=False)
                expected_post = []
                if post_component_pending:
                    expected_post = [(0xd0004408, 0x1d000000), (0xd0004404, 0x20000000),
                                     (0xd0004400, 1), (0xd0004508, post_second_address & 0x3fffffff),
                                     (0xd0004504, 0x20000000), (0xd0004500, 1),
                                     (0xd0008120, 1), (0xd0037218, 1)]
                if (stores != expected_post or copy_calls != [[stack - 80, 0x8000f874, 48]]
                        or copied_templates != [bytes(uc.mem_read(0x8000f874, 48))]
                        or word(0x1ac2268 + 28) != post_first_address
                        or word(0x1ac2268 + 32) != (0 if post_component_pending else post_second_address)
                        or (word(event + 8), word(driver + 4)) != flags_before_post
                        or uc.reg_read(UC_ARM_REG_SP) != stack - 16
                        or uc.reg_read(UC_ARM_REG_CPSR) & 0x80):
                    raise RuntimeError(f'Wrong native post-RAW sequence: {stores}/{copy_calls}')
                post_component_stores = stores.copy()
                if processing_commit:
                    run(0xfe750e62, 0xfe750e66, fresh=False)
                    expected_commit = commit_expected_stores(commit_sequence, commit_gate,
                                                             commit_second_gate, commit_shadow)
                    if (stores != expected_commit or commit_calls != list(COMMIT_TARGETS)
                            or uc.reg_read(UC_ARM_REG_SP) != stack - 16
                            or (word(event + 8), word(driver + 4)) != flags_before_post
                            or uc.reg_read(UC_ARM_REG_CPSR) & 0x80):
                        raise RuntimeError('Wrong connected processing commit')
                    commit_stores = stores.copy()
                    if full_driver:
                        run(0xfe750e66, stop, fresh=False)
                        if (stores != expected_start + [(0xd0037450, 1)]
                                or uc.reg_read(UC_ARM_REG_SP) != stack
                                or uc.reg_read(UC_ARM_REG_R0) != 0
                                or word(0x1ad81c4 + start_channel * 4)
                                or word(0x1ad81c4 + 7 * 4) != (0 if start_optional else 0x5a5a5a5a)
                                or (word(event + 8), word(driver + 4)) != flags_before_post
                                or uc.reg_read(UC_ARM_REG_CPSR) & 0x80):
                            raise RuntimeError(f'Wrong complete driver return: {stores}')
        elif stores or word(event + 8) != ready_flags or word(raw + 36) != pending:
            raise RuntimeError('Blocked start changed flag or address state')
        cases.append({'timer_enabled': timer_enabled, 'supplied_flags': hex(initial_flags),
                      'flags_after_timer': hex(ready_flags), 'start_gate_returned': ready,
                      'pending_address_before_start': hex(raw_target),
                      **({'raw_address_handoff_checked': True,
                          'supplied_initial_pending_address': hex(pending),
                          'raw_pending_at_driver_entry': hex(raw_target),
                          'native_register_priming_stores': [[hex(a), hex(v)] for a, v in priming_stores],
                          'native_packet_publications': publication,
                          'packet_pages_inaccessible_during_driver': bool(packet_addresses),
                          'raw_destination_at_driver_return': hex(word(channel + 8)),
                          'raw_pending_at_driver_return': hex(word(raw + 36))}
                         if address_handoff else {}),
                      'saved_component_word': hex(word(descriptor + 84)),
                      'timer_stores': [[hex(a), hex(v)] for a, v in timer_stores],
                      **({'descriptor_helper_executed': True,
                          'preparation_register_stores': [[hex(a), hex(v)] for a, v in preparation_stores]}
                         if prepare else {}),
                      **({'extra_processing_enabled': True} if active_preparation else {}),
                      **({'continuous_driver_entry_to_raw_return': True,
                          'saf_initialized': initialized_saf,
                          'saf_second_pending': saf_pending,
                          'saf_first_pending': saf_first_pending,
                          'saf_native_callback_registered': saf_callback_registered,
                          'gate_and_component_stores': [[hex(a), hex(v)] for a, v in gate_stores],
                          'component_had_pending_work': component_pending,
                          'intermediate_component_stores': [[hex(a), hex(v)] for a, v in zip(component_registers, (1, 0, 4))]
                          if component_pending else []}
                         if connected_start else {}),
                      'flags_at_end': hex(word(event + 8)),
                      **({'full_driver_returned': True, 'driver_return_value': 0,
                          'driver_native_return_instruction': '0xfe750e88',
                          'supplied_processing_channel': start_channel,
                          'supplied_processing_guard_words': start_guards,
                          'processing_optional_channel_enabled': start_optional,
                          'supplied_processing_optional_channel': 7,
                          'processing_commit_stores': [[hex(a), hex(v)] for a, v in commit_stores]}
                         if full_driver else {}),
                      **({'post_raw_helpers_executed': 6 if full_driver else (4 if processing_commit else 3),
                          'post_raw_stop': 'caller_return' if full_driver else ('0xfe750e66' if processing_commit else '0xfe750e62'),
                          'processing_commit_executed': processing_commit,
                          'post_component_stores': [[hex(a), hex(v)] for a, v in post_component_stores],
                          'post_component_had_pending_work': post_component_pending,
                          'post_component_initialized': post_component_initialized,
                          'post_component_first_address_before': hex(post_first_address),
                          'post_component_second_address_before': hex(post_second_address),
                          'post_component_first_address_after': hex(word(0x1ac2268 + 28)),
                          'post_component_second_address_after': hex(word(0x1ac2268 + 32)),
                          'native_template_copy_bytes': 48,
                          'raw_stage_stores': [[hex(a), hex(v)] for a, v in raw_stores]}
                         if post_raw else {}),
                      'final_stage_stores': [[hex(a), hex(v)] for a, v in stores]})
    return {'main_code_sha256': MAIN_SHA256, 'passed': True, 'cases': cases,
            'physical_register_reads': False, 'native_calls_stubbed': False,
            'hardware_completion_validated': False, 'camera_binding_enabled': False,
            'limits': 'Supplied enabled timer and no-waiter event object, descriptor, '
                      'normal RAW state and passive register RAM. Cases five through '
                      'twenty-five execute descriptor preparation. Cases seven through twenty-five '
                      'also execute intermediate component and SAF paths '
                      'through RAW return, preserving the driver frame. Cases fifteen through '
                      'twenty-five also execute the next three native helpers. Cases nineteen '
                      'through twenty-five additionally execute the entire processing commit. '
                      'Cases twenty-one through twenty-five disable extra processing, exercise the optional '
                      'processing channel off/on, then execute every remaining call through the native '
                      'driver return at FE750E88. The last three compare native register priming '
                      'with one/two actual RAW parameter submissions, revoking packet access '
                      'after setter return. Channel and guard words are supplied. Earlier cases '
                      'omit these intervening calls. '
                      'No success returns are supplied. Timer invocation and initial '
                      'flags are fixture inputs. Physical DMA, scheduling, frame identity '
                      'and buffer reuse timing remain unverified.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    args = parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()), indent=2))


if __name__ == '__main__':
    main()
