# SPDX-License-Identifier: GPL-2.0-or-later
"""Trace the native HIST parameter producer into the EVF RAW publisher.

The default replay supplies a profile; an identified property record enables
native profile lookup and bank publication. Its optional alternate branch also
executes native parameter setup and table selection. Optional history publication
feeds that path from a supplied upstream row through the actual ring commit.
Optional writer geometry feeds published fields into separately entered mode-3
configuration, RAW arithmetic and descriptor packing, stopping before MMIO.
Optional writer dispatch selects/publishes the actual method table from a
supplied selector context, then enters configuration through the native caller.
The separate history-selector mode binds the native current-history getter's
record through the EVF object, without forcing the conditional writer route.
Optional native mode-row initialization replaces the earlier zeroed row fields;
one word per row is left to later callbacks and initially holds a poison marker.
Selected-writer mode retains the resulting native table and executes its
configuration prefix before separate RAW arithmetic/packing slices.
Optional address-field controls resume those native frames with explicit pointer
fixtures, stopping before the downstream parameter-copy call.
Optional parameter-copy mode binds shared storage through the native index-2
getter/caller and executes the original 76-byte copy. Allocation remains supplied.
Optional address publication uses native pool/ring getters and EVF packet stores
to replace direct configuration-address assignments with upstream fixtures.
Initial manager/registry state remain fixtures.
The logger is an explicit cut; its return value is not supplied or consumed.
No pixels, hardware registers or filesystem are accessed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256
from probe_750d_raw_dump import PROPERTY_SHA256


def probe(data, *, property_record=None, alternate_geometry=False, publish_history=False,
          movie_property=False, select_movie_row=False, writer_geometry=False,
          writer_dispatch=False, selector_history=False, initialize_mode_rows=False,
          selected_writer=False, selected_address_fields=False, selected_parameter_copy=False,
          publisher_address_fields=False, evf_owner_flags=False):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    if property_record is not None and (len(property_record) != 0x15b6b0
            or hashlib.sha256(property_record).hexdigest() != PROPERTY_SHA256):
        raise ValueError('Expected the identified 750D 1.1.0 property record')
    if alternate_geometry and property_record is None:
        raise ValueError('Alternate geometry requires the identified property record')
    if publish_history and not alternate_geometry:
        raise ValueError('History publication requires the original alternate-geometry replay')
    if movie_property and not publish_history:
        raise ValueError('Movie property requires native history publication')
    if select_movie_row and not movie_property:
        raise ValueError('Movie row selection requires the movie-property replay')
    if writer_geometry and not select_movie_row:
        raise ValueError('Writer geometry requires native movie row selection')
    if writer_dispatch and not writer_geometry:
        raise ValueError('Writer dispatch requires the connected writer-geometry replay')
    if selector_history and (not select_movie_row or writer_geometry):
        raise ValueError('History selector requires native movie row selection without conditional writer geometry')
    if initialize_mode_rows and not selector_history:
        raise ValueError('Mode-row initialization requires the connected history-selector replay')
    if selected_writer and not initialize_mode_rows:
        raise ValueError('Selected writer requires native mode-row initialization')
    if selected_address_fields and not selected_writer:
        raise ValueError('Selected address fields require selected-writer replay')
    if selected_parameter_copy and not selected_address_fields:
        raise ValueError('Selected parameter copy requires selected address-field controls')
    if publisher_address_fields and not selected_parameter_copy:
        raise ValueError('Publisher address fields require selected parameter copy')
    if evf_owner_flags and (not initialize_mode_rows or selected_writer):
        raise ValueError('EVF owner flags require initialized mode rows without selected-writer replay')
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A15, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                   UC_ARM_REG_R2, UC_ARM_REG_R4, UC_ARM_REG_R5,
                                   UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8,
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
    original_properties = []
    if property_record is not None:
        for property_id in (0x30038, 0x3002c, 0x30002, 0x30039):
            offset = property_record.find(struct.pack('<I', property_id))
            if offset < 0 or offset & 3:
                raise RuntimeError('Original HIST property not found at an aligned entry')
            length = struct.unpack_from('<I', property_record, offset + 4)[0] - 8
            original_properties.append({'id': hex(property_id), 'payload_offset': offset + 8,
                                        'payload_length': length})
        profile = 0xfdcc0000 + original_properties[0]['payload_offset']
        fields = struct.unpack_from('<4h', property_record, original_properties[0]['payload_offset'] + 168)
        definitions = tuple((f'original_profile_mode_{mode}_bank_{bank}', mode, 0, bank, fields)
                            for mode, bank in ((1, 0), (3, 1), (13, 0)))
        if alternate_geometry:
            definitions = tuple((f'original_table_mode_{mode}', mode, 0, bank, values)
                                for mode, bank, values in (
                                    (1, 0, (1600, 638, 200, 80)),
                                    (3, 1, (1600, 354, 200, 43)),
                                    (5, 0, (1600, 1062, 196, 29)),
                                    (6, 1, (1600, 638, 200, 80))))
        if movie_property:
            definitions = (
                ('movie_resolution_0_rate_2500', 5, 0, 0, (1600, 1062, 196, 29)),
                ('movie_resolution_1_rate_5000', 6, 0, 1, (1600, 638, 200, 80)),
                ('movie_resolution_2_rate_2500', 1, 0, 0, (1600, 638, 200, 80)),
                ('movie_selector_14_direct', 5, 0, 1, fields),
            )
            if initialize_mode_rows:
                # Expected outputs from the original type-1 lookup path, not
                # inputs written into the movie row or geometry producer.
                definitions = tuple((name, mode, route, bank,
                                     (1600, 636, 196, 18) if name == 'movie_resolution_1_rate_5000'
                                     else values)
                                    for name, mode, route, bank, values in definitions)
    results = []
    for name, mode, requested_route, bank, fields in definitions:
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
        uc.mem_map(base, (len(data) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(base, data)
        if alternate_geometry:
            # Original ARM memcpy pages from the copied runtime image.
            for runtime, source in ((0x80006000, 0xfed620c8), (0x80007000, 0xfed630c8)):
                uc.mem_map(runtime, 4096, UC_PROT_READ | UC_PROT_EXEC)
                uc.mem_write(runtime, data[source - base:source - base + 4096])
        for address, size in ((caller, 0xe000), (0x26000, 4096), (0x2b000, 4096),
                              (0x43000, 4096), (0x6b000, 4096)):
            uc.mem_map(address, size, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
        if writer_geometry or selected_writer:
            # Scoped RAW driver/table alias, separate from the primary memcpy pages.
            for runtime in (0x8000c000, 0x8000f000):
                source = runtime + 0x7e7473e0
                uc.mem_map(runtime, 4096, UC_PROT_READ | UC_PROT_EXEC)
                uc.mem_write(runtime, data[source - base:source - base + 4096])
            for address, size in ((0x1ac2000, 4096), (0x1ac4000, 4096),
                                  (0x200000, 0x60000)):
                uc.mem_map(address, size, UC_PROT_READ | UC_PROT_WRITE)
        if selected_parameter_copy:
            uc.mem_map(0x36000, 4096, UC_PROT_READ | UC_PROT_WRITE)
        if writer_dispatch or selector_history:
            for address in (0x27000, 0x2f000):
                uc.mem_map(address, 4096, UC_PROT_READ | UC_PROT_WRITE)
        if publish_history:
            uc.mem_map(0x42000, 4096, UC_PROT_READ | UC_PROT_WRITE)
        if movie_property:
            uc.mem_map(0x44000, 4096, UC_PROT_READ | UC_PROT_WRITE)
        if property_record is not None:
            uc.mem_map(0xfdcc0000, (len(property_record) + 4095) & ~4095, UC_PROT_READ)
            uc.mem_write(0xfdcc0000, property_record)
            uc.mem_map(0x5000, 4096, UC_PROT_READ | UC_PROT_WRITE)

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def words(address, count):
            return list(struct.unpack('<' + 'I' * count, uc.mem_read(address, count * 4)))

        if struct.unpack_from('<I', data, 0xfe2ce9e0 - base)[0] != 0x2b280:
            raise RuntimeError('Unexpected HIST manager global')
        put(0x2b280, hist)
        put(hist + 28, 1)  # Actual classifier FE2CEB68 maps this value to route 0.
        if property_record is None:
            put(hist + 112, profile)
        uc.mem_write(hist + 72, bytes([bank]))
        markers = [0x5c000000 + i * 0x100000 for i in range(8)]
        if property_record is None:
            for i, marker in enumerate(markers):
                put(hist + 40 + i * 4, marker)
            uc.mem_write(profile + 168, struct.pack('<4h', *fields))
        else:
            markers = [0x5c000000 + (i // 2) * 1024 + (i % 2) * 8192 for i in range(8)]
            put(0x505c + 4, 0x108000 + 40)
            put(0x108000 + 44, 0x505c)
            put(0x108000 + 24, 0xfdcc0000)
            put(0x108000 + 48, 1)
            put(0x108000 + 52, 0)
        if not publish_history:
            put(context, 7)
            put(context + 12, mode)
            put(context + 56, 0 if alternate_geometry else 1)
        if alternate_geometry and not publish_history:
            put(context + 36, 99)  # Out-of-range selector: native class zero.
        put(0x26a8c + 52, 7)
        if publish_history:
            # Supply the upstream object's selected 60-byte parameter row,
            # not the history context consumed by HIST.
            source_owner = 0x107000
            source_slot = 2 if movie_property else {1: 0, 3: 3, 5: 5, 6: 7}[mode]
            initial_index = {1: 0, 3: 5, 5: 6, 6: 2}[mode]
            next_index = (initial_index + 1) % 7
            source_row = source_owner + 172 + 60 * source_slot
            uc.mem_write(source_owner + 172, b'\xdb' * 480)
            if not initialize_mode_rows:
                uc.mem_write(source_row, bytes(60))
            put(source_owner + 652, 0 if select_movie_row else source_slot)
            if not movie_property:
                put(source_row + 8, mode)
                put(source_row + 32, 99)
            else:
                first, resolution, rate = {
                    'movie_resolution_0_rate_2500': (0, 0, 2500),
                    'movie_resolution_1_rate_5000': (0, 1, 5000),
                    'movie_resolution_2_rate_2500': (0, 2, 2500),
                    'movie_selector_14_direct': (14, 0, 2500),
                }[name]
                movie_words = [first, resolution, rate, 0, 0, 0, 0, 0]
                uc.mem_write(0x105000, struct.pack('<8I', *movie_words))
                put(0x106000, 0x80000039)
                put(0x106004, 0x105000)
                put(0x106008, 32)
                put(0x26c54 + 24, 0)  # One bypasses the native callback body.
            put(0x4250c, 7)
            put(0x26a8c, 1)  # Sequence increment enabled.
            for offset in (12, 28, 36):
                put(0x26a8c + offset, initial_index)
            put(0x26a8c + 8, int(initial_index == 6))
            put(0x26a8c + 24, int(initial_index == 6))
            put(0x4353c + 4 * initial_index, context)
            put(0x43558 + 4 * initial_index, 0x109000)
            put(0x43558 + 4 * next_index, 0x10a000)
            uc.mem_write(context, b'\xcc' * 4144)
        else:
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
        if property_record is not None:
            ranges += ((0xfe2ce166, 0xfe2ce1f6), (0xfe445edc, 0xfe445fd4),
                       (0xfe446d6a, 0xfe446e56), (0xfe4466a8, 0xfe4466ac),
                       (0xfe44a03a, 0xfe44a05a), (0xfe44a070, 0xfe44a086),
                       (0xfe44a090, 0xfe44a092))
        if alternate_geometry:
            ranges += ((0xfe2ce2c0, 0xfe2ce4a6), (0xfe2ce6ba, 0xfe2ce6c8),
                       (0xfe479d3c, 0xfe479e18), (0xfe4249f2, 0xfe424a08),
                       (0xfe49e064, 0xfe49e1a2), (0xfe3ce10c, 0xfe3ce110),
                       (0x80006ff4, 0x80007314))
        if publish_history:
            ranges += ((0xfe0feac8, 0xfe0feae0), (0xfe417f6c, 0xfe417f8a),
                       (0xfe41806a, 0xfe418092), (0xfe4180ae, 0xfe418120),
                       (0xfe417f8a, 0xfe417fc2), (0xfe417ffc, 0xfe418022),
                       (0xfe417f54, 0xfe417f6c), (0xfe419224, 0xfe41923a),
                       (0xfe3ce0cc, 0xfe3ce0d0), (0xfe3cda6c, 0xfe3cda74))
        if movie_property:
            ranges += ((0xfe3c6e2a, 0xfe3c6e50), (0xfe3c6ee8, 0xfe3c6f30),
                       (0xfe3c8532, 0xfe3c8776), (0xfe3c8872, 0xfe3c88b0))
        if select_movie_row:
            ranges += ((0xfe3c6fc2, 0xfe3c6fda), (0xfe3c6ffa, 0xfe3c7012),
                       (0xfe3c70ae, 0xfe3c70dc), (0xfe3c7134, 0xfe3c714a),
                       (0xfe3c8f2c, 0xfe3c8f86), (0xfe3c67fe, 0xfe3c68ce),
                       (0xfe3c68ee, 0xfe3c6900))
        if writer_geometry or selected_writer:
            ranges += ((0xfe28d9f6, 0xfe28da36), (0xfe83952c, 0xfe839536),
                       (0xfe83954e, 0xfe839560), (0x8000c67e, 0x8000c700),
                       (0x8000c454, 0x8000c460))
        if writer_dispatch or selected_writer:
            ranges += ((0xfe1c6a40, 0xfe1c6a5c), (0xfe2489c0, 0xfe248a64),
                       (0xfe248b08, 0xfe248b26), (0xfe30a6cc, 0xfe30a6f4),
                       (0xfe1c6c3e, 0xfe1c6c50), (0xfe28d8dc, 0xfe28da36),
                       (0xfe3d88c2, 0xfe3d88e4), (0xfe3d881c, 0xfe3d882e),
                       (0xfe3d8878, 0xfe3d8890), (0xfe3d889c, 0xfe3d88a0),
                       (0xfe2cfb24, 0xfe2cfb2e), (0xfe28db80, 0xfe28db86))
        if selected_writer:
            ranges += ((0xfe28ff10, 0xfe290040), (0xfe290d6c, 0xfe290e9c),
                       (0xfe291b0c, 0xfe291c3c))
        if selected_address_fields:
            ranges += ((0xfe28da36, 0xfe28da60), (0xfe290040, 0xfe290092),
                       (0xfe290e9c, 0xfe290eee), (0xfe291c3c, 0xfe291c8e))
        if selected_parameter_copy:
            ranges += ((0xfe3806b4, 0xfe3806f0), (0xfe3806fa, 0xfe3806fe),
                       (0xfe28d35c, 0xfe28d364), (0xfe28f86a, 0xfe28f872),
                       (0xfe2907c6, 0xfe2907ce), (0xfe291576, 0xfe29157e),
                       (0xfe28da60, 0xfe28da64), (0xfe290092, 0xfe290096),
                       (0xfe290eee, 0xfe290ef2), (0xfe291c8e, 0xfe291c92))
        if publisher_address_fields:
            ranges += ((0xfe2b91ec, 0xfe2b91fc), (0xfe2b9278, 0xfe2b927e),
                       (0xfe2cedbc, 0xfe2cee32), (0xfe2cee84, 0xfe2ceec0),
                       (0xfe26dad4, 0xfe26daf8))
        if selector_history:
            ranges += ((0xfe4187e6, 0xfe418808), (0xfe2b8b64, 0xfe2b8b6a),
                       (0xfe2b8bb2, 0xfe2b8bc0), (0xfe30a00e, 0xfe30a04c),
                       (0xfe309eba, 0xfe309f14), (0xfe30a7a2, 0xfe30a7b4),
                       (0xfe309e80, 0xfe309eba), (0xfe3ce0cc, 0xfe3ce0d0),
                       (0xfe1c6a40, 0xfe1c6a5c), (0xfe2489c0, 0xfe248b34))
        if initialize_mode_rows:
            ranges += ((0xfe0d3dd8, 0xfe0d3de4), (0xfe0d3de8, 0xfe0d3f60))
        if evf_owner_flags:
            ranges += ((0xfe2b9d6c, 0xfe2b9d7e), (0xfe30abd8, 0xfe30abe4),
                       (0xfe1c6a96, 0xfe1c6b44), (0xfe2b8838, 0xfe2b8842),
                       (0xfe2b90c8, 0xfe2b90d0), (0xfe2b9528, 0xfe2b952c),
                       (0xfe2b9054, 0xfe2b9080), (0xfe2b8cd4, 0xfe2b8cd8),
                       (0xfe2b911a, 0xfe2b9132))
        reached, errors, field_reads, property_requests = [], [], [], []
        selection_reads, lut_reads = [], []
        history_reads = set()
        boundary = stop
        initializing = False
        setting_parameters = False
        publishing_history = False
        setting_movie = False
        selecting_view = False
        configuring_writer = False
        writer_driver = 0x10c600 if selected_writer else 0x10b000
        writer_calls = []
        binding_history = False
        history_selector_calls = []
        bound_history_reads = []
        initializing_mode_rows = False
        initialized_row_bytes = set()
        initialized_table_inputs = []
        selected_row_callback_bytes = set()
        setting_evf_flags = False
        evf_flag_writes, evf_flag_calls, evf_mode_reads = [], [], []

        def code_guard(emulator, address, size, _):
            if setting_evf_flags and address in (0xfe30abd8, 0xfe30abdc, 0xfe30abe0,
                                                0xfe1c6a96, 0xfe1c6ad0, 0xfe1c6b0a):
                evf_flag_calls.append(hex(address))
            if initialize_mode_rows and address == 0xfe49e0fc:
                initialized_table_inputs.append(words(emulator.reg_read(UC_ARM_REG_R1), 3))
            if binding_history and address in (
                    0xfe4187e6, 0xfe30a00e, 0xfe309eba, 0xfe309e80,
                    0xfe1c6a40, 0xfe2489e2, 0xfe2489c0):
                history_selector_calls.append(hex(address))
            if (writer_dispatch or selected_writer) and configuring_writer and address in (
                    0xfe1c6a40, 0xfe2489e2, 0xfe2489c0, 0xfe30a6cc,
                    0xfe1c6c3e, 0xfe28d8dc, 0xfe28ff10, 0xfe290d6c, 0xfe291b0c,
                    0xfe3d88c2, 0xfe3d881c, 0xfe2cfb24):
                writer_calls.append(hex(address))
            if address == 0xfe446d6a:
                property_requests.append(emulator.reg_read(UC_ARM_REG_R0))
            if address == boundary:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address < address + size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected producer code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if setting_evf_flags and address == 0x2725c and size == 4:
                evf_mode_reads.append(words(address,1)[0])
            if binding_history and context <= address < context + 4144:
                bound_history_reads.append([address - context, size])
            if publish_history and context <= address < context + 4144:
                history_reads.add(address - context)
            if profile <= address < profile + 256:
                field_reads.append(address - profile)
            if alternate_geometry:
                selection = 0xfdcc0000 + original_properties[3]['payload_offset']
                secondary = 0xfdcc0000 + original_properties[1]['payload_offset']
                if selection <= address < selection + original_properties[3]['payload_length']:
                    selection_reads.append([address - selection, size])
                if secondary + 1796 <= address < secondary + 1828:
                    lut_reads.append([address - secondary, size])
            if 0xd0000000 <= address < 0xe0000000:
                errors.append(f'Unexpected physical read {address:#x}')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, _value, _):
            if setting_evf_flags and size == 4 and (address-0x10c000 in (52,56,80,84,88)
                                                   or address == 0x26b94+52):
                evf_flag_writes.append([hex(address),_value])
                return
            if publisher_address_fields and configuring_writer and size == 4 and address in (
                    0x10c904, 0x10c944):
                return
            if selected_parameter_copy and configuring_writer and (
                    0x10c808 <= address < address + size <= 0x10c854
                    or size == 4 and address in (0x2f244 + 32, 0x2f32c + 32,
                                                0x2f37c + 32, 0x2f3cc + 32)):
                return
            if (initialize_mode_rows and not initializing_mode_rows
                    and source_row <= address < address + size <= source_row + 60):
                selected_row_callback_bytes.update(range(address - source_row, address - source_row + size))
            if initializing_mode_rows and (source_owner + 172 <= address < address + size <= source_owner + 652
                    or source_owner + 1768 <= address < address + size <= source_owner + 1776):
                initialized_row_bytes.update(range(address - source_owner, address - source_owner + size))
                return
            if binding_history and (any(lo <= address < address + size <= hi for lo, hi in (
                    (published, published + 0x130), (0x10b100, 0x10b12c)))
                    or size == 4 and address in (0x27258, 0x2725c, 0x27260, 0x2b324)):
                return
            if configuring_writer and writer_driver <= address < address + size <= writer_driver + 0x120:
                return
            if configuring_writer and (writer_dispatch or selected_writer) and size == 4 and address in (
                    0x27258, 0x2725c, 0x27260, 0x2b324,
                    0x10c528, 0x10c52c, 0x10c530, 0x10c534):
                return
            if selecting_view:
                if stack - 320 <= address < address + size <= stack:
                    return
                if size == 4 and address - source_owner in (
                        220, 264, 340, 384, 652, 656, 660, 1616, 2128, 3892, 3924):
                    return
            if setting_movie:
                if 0x44d10 <= address < address + size <= 0x44d30:
                    return
                if size == 4 and (address - source_owner in
                        (296, 300, 304, 316, 324, 336, 344, 1648)
                        or address in (0x4250c + 2412, 0x26a8c + 20)):
                    return
            if publishing_history:
                if any(lo <= address < address + size <= hi for lo, hi in (
                        (context, context + 4144), (0x4250c, 0x4254c),
                        (0x10a004, 0x10a01c))):
                    return
                if size == 4 and (address in (0x10a000, 0x10a01c, 0x10a070)
                        or address - 0x26a8c in (8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 52, 56)):
                    return
            if setting_parameters and (address - hist, size) in (
                    (128, 4), (132, 2), (136, 4), (140, 4), (144, 4),
                    (172, 2), (174, 2), (176, 4), (180, 4), (184, 4)):
                return
            if initializing and size == 4 and address - hist in (
                    40, 44, 48, 52, 56, 60, 64, 68, 76, 80, 84, 88, 92, 96, 100, 104,
                    112, 116, 120, 124):
                return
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
            uc.emu_start(entry | 1, base + len(data),
                         count=20000 if initializing or publishing_history else 1024, timeout=500_000)
            if errors or reached != [target]:
                raise RuntimeError(f'{name}: incomplete producer stage {errors}/{reached}')

        if initialize_mode_rows:
            initializing_mode_rows = True
            uc.reg_write(UC_ARM_REG_R4, source_owner)
            uc.reg_write(UC_ARM_REG_SP, stack)
            run(0xfe0d3dd8, 0xfe0d3de4)
            # The intervening helper is outside this initializer replay. R4/R5
            # are retained from the native prefix; no row contents are supplied.
            run(0xfe0d3de8, 0xfe0d3f60)
            initializing_mode_rows = False
            untouched_row_bytes = {172 + 60 * index + byte
                                   for index in range(8) for byte in range(44, 48)}
            if initialized_row_bytes != ((set(range(172, 652)) - untouched_row_bytes)
                                         | set(range(1768, 1776))):
                raise RuntimeError('Native mode-row initializer write coverage mismatch')
            if any(words(source_owner + 172 + 60 * index + 44, 1) != [0xdbdbdbdb]
                   for index in range(8)):
                raise RuntimeError('Initializer changed an explicitly unwritten row marker')
            if uc.reg_read(UC_ARM_REG_R4) != source_owner:
                raise RuntimeError('Native mode-row initializer did not restore the owner base')
            initialized_row_prefixes = [words(source_owner + 172 + 60 * index, 3) for index in range(8)]

        if property_record is not None:
            initializing = True
            if struct.unpack_from('<I', data, 0xfe2ce550 - base)[0] != 0x30038:
                raise RuntimeError('Unexpected original HIST profile property ID')
            # Original post-allocation continuation through bank publication
            # and four property lookups. Allocation itself is not executed.
            uc.reg_write(UC_ARM_REG_SP, stack)
            uc.reg_write(UC_ARM_REG_R0, 0x5c000000)
            uc.reg_write(UC_ARM_REG_R1, hist)
            uc.reg_write(UC_ARM_REG_R5, 0x2b280)
            run(0xfe2ce166, 0xfe2ce1f6)
            if words(hist + 40, 8) != markers or words(hist + 76, 8) != [value + 4096 for value in markers]:
                raise RuntimeError('Wrong native HIST bank pointer publication')
            expected_pointers = [0xfdcc0000 + item['payload_offset'] for item in original_properties]
            if words(hist + 112, 4) != expected_pointers or uc.reg_read(UC_ARM_REG_SP) != stack:
                raise RuntimeError('HIST initializer did not obtain the original profile pointers')
            if property_requests != [0x30038, 0x3002c, 0x30002, 0x30039]:
                raise RuntimeError('Wrong native HIST property-service requests')
            initializing = False
            field_reads.clear()
            # Restore only fixture scratch; property pointers/bank stores are
            # left exactly as published by the native initialization slices.
            uc.mem_write(stack - 256, b'\xa5' * 256)

        history_result = None
        movie_result = None
        view_transitions = []

        def select_view(value):
            nonlocal selecting_view
            # A separate supplied property message; retain all owner state
            # produced by the preceding native property callbacks.
            put(0x106000, 0x80030037)
            put(0x106004, 0x105100)
            put(0x106008, 4)
            put(0x105100, value)
            selecting_view = True
            uc.reg_write(UC_ARM_REG_R0, source_owner)
            uc.reg_write(UC_ARM_REG_R1, 0x106000)
            uc.reg_write(UC_ARM_REG_SP, stack)
            run(0xfe3c6e2a, 0xfe3c8f40)
            # Both diagnostic continuations replace R0 themselves. Keep
            # the actual callback/helper frames; supply no return values.
            run(0xfe3c8f44, 0xfe3c681a)
            run(0xfe3c681e, 0xfe3c8f86)
            selecting_view = False
            expected_slot = 2 if value else 0
            if (words(source_owner + 652, 1) != [expected_slot]
                    or words(source_owner + 656, 1) != [expected_slot]
                    or words(source_owner + 1616, 1) != [expected_slot]
                    or words(source_owner + 3892, 1) != [value]
                    or uc.reg_read(UC_ARM_REG_SP) != stack - 224):
                raise RuntimeError('Wrong native fixed-movie/view-row transition')
            view_transitions.append({'supplied_property_id': '0x80030037',
                                     'supplied_property_value': value,
                                     'native_selected_row': expected_slot,
                                     'native_view_type': words(source_owner + 656, 1)[0],
                                     'helper_returned_to_original_callback': True,
                                     'callback_return_executed': False})
        uses_alternative = alternate_geometry and not (movie_property and first == 14)
        if movie_property:
            setting_movie = True
            uc.reg_write(UC_ARM_REG_R0, source_owner)
            uc.reg_write(UC_ARM_REG_R1, 0x106000)
            uc.reg_write(UC_ARM_REG_SP, stack)
            run(0xfe3c6e2a, 0xfe3c8758)
            # Logger cut: continuation sets every scalar argument itself.
            # Preserve the actual 224-byte callback frame until the next cut.
            run(0xfe3c875c, 0xfe3c88b0)
            setting_movie = False
            expected_mode_words = [mode, {0: 0, 1: 1, 2: 2}[resolution]]
            direct = int(first == 14)
            if (words(source_owner + 300, 2) != expected_mode_words
                    or words(source_owner + 296, 1) != [1 if rate == 5000 or first == 14 else 3]
                    or words(source_owner + 344, 1) != [direct]
                    or words(source_owner + 324, 1) != [5 if resolution == 2 else 6]
                    or words(0x44d10, 8) != movie_words
                    or uc.reg_read(UC_ARM_REG_SP) != stack - 224):
                raise RuntimeError('Wrong native movie-property transformation or callback frame')
            movie_result = {'supplied_property_id': hex(0x80000039),
                            'supplied_property_words': movie_words,
                            'native_internal_mode': mode, 'native_direct_branch': direct,
                            'native_rate_index': words(source_owner + 296, 1)[0],
                            'native_classification_input': words(source_owner + 324, 1)[0],
                            'callback_frame_bytes_at_cut': 224,
                            'callback_return_executed': False}
            # The callback is deliberately bounded before its remaining
            # notifications/cleanup. Enter the separate publication stage
            # on the original fixture stack; do not manufacture a return.
        if select_movie_row:
            select_view(1)
        if publish_history:
            publishing_history = True
            uc.reg_write(UC_ARM_REG_R4, source_owner)
            uc.reg_write(UC_ARM_REG_SP, stack)
            run(0xfe0feac8, 0xfe0feae0)
            if bytes(uc.mem_read(0x42510, 60)) != bytes(uc.mem_read(source_row, 60)):
                raise RuntimeError('Native source-row publication did not populate temporary context')
            snapshot = bytes(uc.mem_read(0x4250c, 4144))
            uc.reg_write(UC_ARM_REG_SP, stack)
            uc.reg_write(UC_ARM_REG_LR, stop | 1)
            run(0xfe4180d0, stop)
            publishing_history = False
            if bytes(uc.mem_read(context, 4144)) != snapshot:
                raise RuntimeError('Native history commit changed the supplied context snapshot')
            manager = words(0x26a8c, 15)
            if (manager[3:5] != [next_index, initial_index]
                    or manager[7:9] != [next_index, initial_index]
                    or manager[9:12] != [next_index, initial_index, 1] or manager[13] != 8
                    or manager[2] != int(initial_index in (5, 6))
                    or manager[6] != int(initial_index in (5, 6))
                    or manager[5] != 0 or manager[14] != 0
                    or words(0x4250c, 1) != [8] or words(0x10a000, 1) != [8]
                    or uc.reg_read(UC_ARM_REG_SP) != stack):
                raise RuntimeError('Wrong native history indices, keys or stack restoration')
            history_result = {'source_row_slot': source_slot, 'initial_ring_index': initial_index,
                              'snapshot_bytes': 4144,
                              'snapshot_frame_key': words(context, 1)[0],
                              'next_temporary_frame_key': words(0x4250c, 1)[0],
                              'native_history_write_index': manager[3],
                              'native_history_read_index': manager[4],
                              'snapshot_matches_temporary_input': True}

        selection_keys = None
        if alternate_geometry:
            setting_parameters = True
            uc.reg_write(UC_ARM_REG_R0, 7)
            uc.reg_write(UC_ARM_REG_SP, stack)
            uc.reg_write(UC_ARM_REG_LR, stop | 1)
            run(0xfe2ce2c0, stop)
            setting_parameters = False
            selection_keys = list(struct.unpack('<2H', uc.mem_read(hist + 172, 4)))
            if selection_keys != {1: [3, 5], 3: [3, 9], 5: [3, 3], 6: [3, 5]}[mode]:
                raise RuntimeError('Wrong native property-derived selection keys')
            if uc.reg_read(UC_ARM_REG_SP) != stack:
                raise RuntimeError('HIST parameter setter did not restore the stack')
            field_reads.clear()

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
        if uses_alternative:
            index = {1: 0, 3: 3, 5: 1, 6: 0}[mode]
            if initialize_mode_rows:
                index = {1: 0, 5: 1, 6: 2}[mode]
            profile_class = (2 if resolution == 2 else 3) if movie_property else 0
            expected_reads = [176 + 2 * profile_class, 184 + 2 * profile_class,
                              92 + index * 8, 96 + index * 8]
            offset = 88 + mode * 32
            row = {1: 1, 3: 11, 5: 0, 6: 1}[mode]
            if initialize_mode_rows:
                row = {1: 9, 5: 3, 6: 7}[mode]
            if (selection_reads != [[offset, 2], [offset + 2, 2]]
                    or lut_reads != [[1796 + row * 2, 2]]):
                raise RuntimeError(f'{name}: wrong original selection-table read provenance: {selection_reads}/{lut_reads}')
        elif movie_property:
            offset = 88 + mode * 32
            if selection_reads != [[offset, 2], [offset + 2, 2]] or lut_reads:
                raise RuntimeError('Direct movie branch unexpectedly consumed the alternative LUT')
        if field_reads != expected_reads:
            raise RuntimeError(f'{name}: wrong profile read provenance {field_reads}/{expected_reads}')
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
                        ('supplied_signed_profile_fields' if property_record is None
                         else 'original_signed_profile_fields'): list(fields),
                        'profile_offsets_read': field_reads, 'native_admitted': admitted,
                        'produced_u32_words': produced, 'published_u32_words': published_fields})
        if alternate_geometry:
            results[-1]['native_property_30039_selection_keys'] = selection_keys
            results[-1]['property_30039_reads_offset_size'] = selection_reads
            results[-1]['property_3002c_lut_reads_offset_size'] = lut_reads
        if publish_history:
            if not {0, 12, 36, 56}.issubset(history_reads):
                raise RuntimeError('HIST did not consume the natively published context fields')
            results[-1]['native_history_publication'] = history_result
            results[-1]['native_history_context_offsets_read'] = sorted(history_reads)
        if movie_property:
            hist_class = words(hist + 128, 1)[0]
            if hist_class != (2 if resolution == 2 else 7):
                raise RuntimeError('Wrong movie-derived HIST class selector')
            movie_result['native_hist_class_selector'] = hist_class
            results[-1]['native_movie_property'] = movie_result
        if select_movie_row:
            selected_row_snapshot = bytes(uc.mem_read(source_row, 60))
            committed_snapshot = bytes(uc.mem_read(context, 4144))
            select_view(0)
            if (bytes(uc.mem_read(source_row, 60)) != selected_row_snapshot
                    or bytes(uc.mem_read(context, 4144)) != committed_snapshot
                    or words(published + 0x74 + 124, 8) != published_fields):
                raise RuntimeError('View disable changed the movie row or committed history')
            uc.reg_write(UC_ARM_REG_R0, 7)
            uc.reg_write(UC_ARM_REG_SP, stack)
            uc.reg_write(UC_ARM_REG_LR, stop | 1)
            run(0xfe418808, stop)
            if (uc.reg_read(UC_ARM_REG_R0) != context
                    or uc.reg_read(UC_ARM_REG_SP) != stack):
                raise RuntimeError('Native history getter lost the saved context after view disable')
            results[-1]['native_view_transitions'] = view_transitions
            results[-1]['view_disable_preserved_committed_context'] = True
            results[-1]['native_history_getter_after_view_disable'] = True
        if selector_history:
            # Native getter -> EVF parameter block -> native object binding.
            # The host supplies object storage, not its history-record pointer.
            binding_history = True
            object_address, container, auxiliary = 0x10b100, 0x10b000, 0x10c000
            uc.reg_write(UC_ARM_REG_SP, stack)
            run(0xfe2b8b64, 0xfe2b8b6a)
            if uc.reg_read(UC_ARM_REG_R4) != context:
                raise RuntimeError('Current-history getter selected another native record')
            uc.mem_write(stack + 36, bytes(80))
            put(object_address, words(0xfea517ec, 1)[0])
            put(container + 60, object_address)
            uc.reg_write(UC_ARM_REG_R5, container)
            uc.reg_write(UC_ARM_REG_R8, 0)
            uc.reg_write(UC_ARM_REG_R6, auxiliary)
            run(0xfe2b8bb2, 0xfe30a04c)
            if (words(object_address + 32, 3) != [auxiliary, context, 0]
                    or words(published + 0x74 + 176, 3) != [auxiliary, context, 0]
                    or uc.reg_read(UC_ARM_REG_SP) != stack - 16):
                raise RuntimeError('Native EVF binding lost its history source pointer')
            # The binder is stopped before its next downstream call. Enter a
            # separate, reviewed consumer slice with the same bound object.
            put(0x2b324, 19)
            put(0x27258, 0)
            uc.reg_write(UC_ARM_REG_SP, stack)
            uc.reg_write(UC_ARM_REG_R4, object_address)
            run(0xfe30a7a2, 0xfe3ce0fc)
            continuations = []
            rejected = False
            for index in range(3):
                continuation = uc.reg_read(UC_ARM_REG_LR) & ~1
                if continuation == 0xfe248afc:
                    rejected = True
                    break
                expected_continuation = (0xfe248a12, 0xfe248b1e, 0xfe2489d2)[index]
                if continuation != expected_continuation:
                    raise RuntimeError('Unexpected history-selector logger continuation')
                continuations.append(hex(continuation))
                if index == 2:
                    run(continuation, 0xfe30a7b4)
                else:
                    run(continuation, 0xfe3ce0fc)
            expected_row = ({'movie_resolution_0_rate_2500': 5,
                             'movie_resolution_1_rate_5000': 6,
                             'movie_resolution_2_rate_2500': 7,
                             'movie_selector_14_direct': 3} if initialize_mode_rows else
                            {'movie_resolution_0_rate_2500': 5,
                             'movie_resolution_1_rate_5000': None,
                             'movie_resolution_2_rate_2500': 0,
                             'movie_selector_14_direct': 5})[name]
            if words(published, 15) != words(context + 4, 15):
                raise RuntimeError('Native selector publication changed committed record fields')
            covered = {byte for offset, size in bound_history_reads
                       for byte in range(offset, offset + size)}
            if covered != set(range(4, 76)) | set(range(1092, 1096)) | set(range(1100, 1104)):
                raise RuntimeError('Wrong bound-history source-read provenance')
            if expected_row is None:
                if not rejected or words(0x27258, 1) != [0] or words(0x2b324, 1) != [19]:
                    raise RuntimeError('Unsupported history context published a table')
            elif (rejected or words(0x27258, 2) != [0xfea559f4 + expected_row * 72, expected_row]
                  or words(0x2b324, 1) != [expected_row]
                  or uc.reg_read(UC_ARM_REG_SP) != stack):
                raise RuntimeError('Wrong native history-derived method selection')
            expected_calls = [hex(a) for a in (0xfe4187e6, 0xfe30a00e, 0xfe309eba,
                                               0xfe309e80, 0xfe1c6a40, 0xfe2489e2)]
            if expected_row is not None:
                expected_calls.append('0xfe2489c0')
            if history_selector_calls != expected_calls:
                raise RuntimeError('Wrong history binding/selector native call order')
            if words(published + 0x74 + 124, 8) != published_fields:
                raise RuntimeError('History binding changed the earlier EVF geometry')
            results[-1]['native_history_selector'] = {
                'native_calls_reached': history_selector_calls,
                'native_published_selector_words': words(published, 3),
                'native_selected_table_row': expected_row,
                'stopped_before_invalid_context_diagnostic': rejected,
                'logger_continuations': continuations,
                'history_pointer_retained_through_native_binding': True,
                'committed_record_byte_ranges_read': [[4, 76], [1092, 1096], [1100, 1104]],
                'source_record_key_read': False,
                'earlier_geometry_publication_preserved': True}
            if initialize_mode_rows:
                selected_initialized_bytes = {byte - (172 + 60 * source_slot)
                                              for byte in initialized_row_bytes
                                              if 172 + 60 * source_slot <= byte < 172 + 60 * source_slot + 60}
                if (selected_initialized_bytes | selected_row_callback_bytes != set(range(60))
                        or words(context + 48, 1) != [1 if rate == 5000 or first == 14 else 3]):
                    raise RuntimeError('Native callbacks did not complete the selected row initialization')
                if initialized_table_inputs != ([[1, 0, 0]]
                                                if uses_alternative else []):
                    raise RuntimeError(f'{name}: wrong initialized HIST table inputs: {initialized_table_inputs}')
                results[-1]['native_mode_row_initialization'] = {
                    'initial_row_prefixes': initialized_row_prefixes,
                    'mode_row_bytes_written_by_native_code': 448,
                    'unwritten_word_offset_per_row': 44,
                    'unwritten_word_fixture': '0xdbdbdbdb',
                    'selected_row_bytes_written_by_native_initializer_or_callbacks': 60,
                    'selected_row_word_44_after_callbacks': words(context + 48, 1)[0],
                    'native_hist_table_selector_input_prefixes': initialized_table_inputs,
                    'selected_row_first_word_after_movie_properties': words(context + 4, 1)[0]}
        if evf_owner_flags:
            # Preserve the original-property/history-selected registration.
            # Only the ancillary EVF storage is supplied, not its flag outputs.
            saved_cpu=uc.context_save()
            saved_registration=words(0x27258,3)
            saved_geometry=bytes(uc.mem_read(published,0x130))
            # Handler context and global registration block are distinct.
            # The native task constructor allocates a 200-byte context; the
            # state-object pointer is separately published at global +0.
            owner,global_owner=0x10c000,0x26b94
            for offset in (52,56,80,84,88): put(owner+offset,0xdbdbdbdb)
            put(global_owner+52,0xdbdbdbdb)
            put(global_owner+104,0)  # Exclude the unrelated VD error/shutdown branch.
            setting_evf_flags=True
            uc.reg_write(UC_ARM_REG_SP,stack)
            uc.reg_write(UC_ARM_REG_LR,stop|1)
            uc.reg_write(UC_ARM_REG_R4,owner)
            run(0xfe2b9d6c,0xfe2b9d7e)
            flags=words(owner+80,3)
            if flags != [1,0,1]:
                raise RuntimeError(f'Unexpected native EVF mode flags: {flags}')
            run(0xfe2b8838,0xfe2b8842)  # Native literal/global + zero setup.
            if words(owner+52,1) != [0xdbdbdbdb] or words(global_owner+52,1) != [0]:
                raise RuntimeError('Global initialization was confused with handler-context state')
            lifecycle=[[words(owner+52,1)[0],words(global_owner+52,1)[0]]]
            admission_points=[]
            def check_pool_admission():
                run(0xfe2b911a,0xfe2ceec0)
                if uc.reg_read(UC_ARM_REG_R0) != 2:
                    raise RuntimeError('Native mode/context flags did not select pool-2 retirement')
                admission_points.append([words(owner+52,1)[0],words(global_owner+52,1)[0]])
            run(0xfe2b8cd4,0xfe2b8cd8)  # Separate native context setter: MOV 1; STR.
            lifecycle.append([words(owner+52,1)[0],words(global_owner+52,1)[0]])
            check_pool_admission()
            run(0xfe2b9054,0xfe3ce0fc)
            if uc.reg_read(UC_ARM_REG_LR)&~1 != 0xfe2b9066:
                raise RuntimeError('Unexpected VD flag logger continuation')
            run(0xfe2b9066,0xfe2b9080)
            lifecycle.append([words(owner+52,1)[0],words(global_owner+52,1)[0]])
            check_pool_admission()
            run(0xfe2b90c8,0xfe2b90d0)  # Native R10=1; stop before history call.
            run(0xfe2b9528,0xfe2b952c)  # Separate tail, configuration call omitted.
            lifecycle.append([words(owner+52,1)[0],words(global_owner+52,1)[0]])
            check_pool_admission()
            run(0xfe2b9054,0xfe2b9080)
            lifecycle.append([words(owner+52,1)[0],words(global_owner+52,1)[0]])
            expected_writes=[[hex(owner+80),1],[hex(owner+84),0],[hex(owner+88),1],
                             [hex(global_owner+52),0],[hex(owner+52),1],[hex(owner+52),4],
                             [hex(owner+56),1],[hex(global_owner+52),1]]
            if (lifecycle != [[0xdbdbdbdb,0],[1,0],[4,0],[4,1],[4,1]] or evf_flag_writes != expected_writes
                    or words(0x27258,3) != saved_registration
                    or bytes(uc.mem_read(published,0x130)) != saved_geometry):
                raise RuntimeError('EVF flags changed registration/geometry or lifecycle order')
            expected_calls=['0xfe30abd8','0xfe1c6a96','0xfe30abdc','0xfe1c6ad0',
                            '0xfe30abe0','0xfe1c6b0a']
            if evf_flag_calls != expected_calls or evf_mode_reads != [saved_registration[1]]*3:
                raise RuntimeError('EVF flags did not use original mode getters')
            results[-1]['native_evf_owner_flags']={
                'selected_mode_index':saved_registration[1],
                'handler_context_fixture':hex(owner),'global_block':hex(global_owner),
                'native_context_80_84_88':flags,
                'context52_global52_after_init_start_vd_param_vd':lifecycle,
                'pool2_retirement_admission_context52_global52':admission_points,
                'admission_stopped_before': '0xfe2ceec0',
                'native_flag_writes':evf_flag_writes,'native_calls':evf_flag_calls,
                'native_mode_index_reads':evf_mode_reads,
                'mode_or_flag_outputs_supplied_directly':False,
                'parameter_configuration_call_executed':False,
                'full_evf_handlers_executed':False,
                'earlier_registration_and_geometry_preserved':True}
            setting_evf_flags=False
            uc.context_restore(saved_cpu)
        if writer_geometry or selected_writer:
            # Either the old conditional mode-3 fixture or the method selected
            # by initialized history. Live activation remains outside the replay.
            # No geometry fields are rewritten by the host.
            driver, config, state = writer_driver, published + 0x74, 0x1ac2220
            configuring_writer = True
            uc.reg_write(UC_ARM_REG_SP, stack)
            uc.reg_write(UC_ARM_REG_LR, stop | 1)
            if selected_writer:
                method, method_state, continuation, geometry_stop, state_literal = {
                    3: (0xfe28d8dc, 0x2f244, 0xfe28d908, 0xfe28da36, 0xfe28dc90),
                    5: (0xfe28ff10, 0x2f32c, 0xfe28ff3c, 0xfe290040, 0xfe290164),
                    6: (0xfe290d6c, 0x2f37c, 0xfe290d98, 0xfe290e9c, 0xfe291134),
                    7: (0xfe291b0c, 0x2f3cc, 0xfe291b38, 0xfe291c3c, 0xfe291ed4),
                }[expected_row]
                table = words(0x27258, 1)[0]
                if (words(table + 48, 1) != [method | 1]
                        or words(state_literal, 1) != [method_state]):
                    raise RuntimeError('Unexpected selected configuration method/state binding')
                # Explicit initialized driver/resources and non-geometry pointer
                # fixtures. The native-selected table and geometry are retained.
                if selected_parameter_copy:
                    # Supplied shared-manager initialization and allocated storage;
                    # the getter result itself is stored by the native caller.
                    if words(0xfe3807e0, 1) != [0x36720]:
                        raise RuntimeError('Unexpected shared parameter manager')
                    put(0x36720 + 20, 1)
                    put(0x36720 + 28, 0x10c800)
                    uc.mem_write(0x10c800, bytes([0xdb]) * 88)
                    uc.mem_write(0x10c858, bytes([0xa5]) * 8)
                    binding_start = {3: 0xfe28d35c, 5: 0xfe28f86a,
                                     6: 0xfe2907c6, 7: 0xfe291576}[expected_row]
                    before_binding = uc.context_save()
                    put(method_state + 32, 0xdbdbdbdb)
                    uc.reg_write(UC_ARM_REG_R4, method_state)
                    run(binding_start, binding_start + 8)
                    if (words(method_state + 32, 1) != [0x10c800]
                            or uc.reg_read(UC_ARM_REG_SP) != stack):
                        raise RuntimeError('Native shared parameter binding mismatch')
                    uc.context_restore(before_binding)
                put(method_state, 1)
                put(method_state + 12, 1)
                put(method_state + 44, driver)
                put(0x6b580, 0x10b400)
                put(0x2b32c + 24, 0x10c500)
                resource_values = [0x110, 0x220, 0x330, 0x440]
                uc.mem_write(0x10c528, struct.pack('<4I', *resource_values))
                put(config + 12, 0x10c200)
                put(config + 28, 0x10c240)
                uc.reg_write(UC_ARM_REG_R0, object_address)
                run(0xfe30a6cc, 0xfe3ce0fc)
                if uc.reg_read(UC_ARM_REG_LR) & ~1 != continuation:
                    raise RuntimeError('Selected method entered an unreviewed logger continuation')
                run(continuation, geometry_stop)
                expected_calls = [hex(a) for a in (0xfe30a6cc, 0xfe1c6c3e, method, 0xfe3d88c2)]
                if expected_row == 3:
                    expected_calls.extend(['0xfe3d881c'] * 4)
                expected_calls.append('0xfe2cfb24')
                if (writer_calls != expected_calls or words(0x27258, 1) != [table]
                        or words(config + 124, 8) != published_fields
                        or uc.reg_read(UC_ARM_REG_SP) != stack - 32):
                    raise RuntimeError('Native selected-writer configuration route mismatch')
                if words(0x10c528, 4) != ([0] * 4 if expected_row == 3 else resource_values):
                    raise RuntimeError('Wrong resource consumption before the geometry boundary')
                address_trials = []
                if selected_address_fields:
                    # Preserve the native configuration frame. Controlled pointer
                    # trials are not live buffer identities or geometry outputs.
                    saved_context = uc.context_save()
                    saved_driver = bytes(uc.mem_read(driver, 0x120))
                    saved_resources = bytes(uc.mem_read(0x10c528, 16))
                    saved_primary = words(config + 104, 1)[0]
                    saved_secondary = words(config + 112, 1)[0]
                    saved_config = bytes(uc.mem_read(config, 208))
                    saved_calls = list(writer_calls)
                    address_stop = {3: 0xfe28da60, 5: 0xfe290092,
                                    6: 0xfe290eee, 7: 0xfe291c8e}[expected_row]
                    for secondary in (0, 0x5c72c000):
                        uc.context_restore(saved_context)
                        uc.mem_write(driver, saved_driver)
                        uc.mem_write(0x10c528, saved_resources)
                        writer_calls[:] = saved_calls
                        publisher_result = None
                        if publisher_address_fields:
                            # Inputs belong to explicit upstream pool/ring fixtures.
                            # No host assignment to the final address fields.
                            uc.mem_write(config, saved_config)
                            if (words(0xfe2cf044, 1) != [0x2b29c]
                                    or words(0xfe2cf04c, 1) != [0x6b4e4]
                                    or words(0xfe26db94, 1) != [0x27130]):
                                raise RuntimeError('Unexpected native pool/ring manager binding')
                            put(0x2b29c, 1)
                            signature = words(0xfea558c8, 1)[0]
                            for pool_index, owner, entries, pointer in (
                                    (2, 0x10c880, 0x10c900, 0x5c52c000),
                                    (3, 0x10c8c0, 0x10c940, 0x5c62c000)):
                                put(0x6b4e4 + pool_index * 4, owner)
                                put(owner, signature)
                                put(owner + 8, entries)
                                put(owner + 16, 1)
                                put(owner + 20, 0)
                                put(entries, pointer)
                                put(entries + 4, 0)
                            put(0x27130 + 24, 2)
                            put(0x27130 + 40 + 2 * 4, secondary)
                            retained_writer_context = uc.context_save()
                            uc.reg_write(UC_ARM_REG_SP, stack)
                            run(0xfe2b91ec, 0xfe3ce0fc)
                            if uc.reg_read(UC_ARM_REG_LR) & ~1 != 0xfe2ceeb2:
                                raise RuntimeError('First pool getter reached an unreviewed logger')
                            run(0xfe2ceeb2, 0xfe3ce0fc)
                            if uc.reg_read(UC_ARM_REG_LR) & ~1 != 0xfe2ceeb2:
                                raise RuntimeError('Second pool getter reached an unreviewed logger')
                            run(0xfe2ceeb2, 0xfe2b91fc)
                            run(0xfe2b9278, 0xfe3ce0fc)
                            if uc.reg_read(UC_ARM_REG_LR) & ~1 != 0xfe26daee:
                                raise RuntimeError('Ring getter reached an unreviewed logger')
                            run(0xfe26daee, 0xfe2b927e)
                            if (words(stack + 212, 4) != [0x5c52c000, 0x5c62c000,
                                                          0, secondary]
                                    or words(0x10c904, 1) != [1]
                                    or words(0x10c944, 1) != [1]):
                                raise RuntimeError('Native EVF packet address provenance mismatch')
                            uc.reg_write(UC_ARM_REG_R0, stack + 0xc0)
                            uc.reg_write(UC_ARM_REG_LR, stop | 1)
                            run(0xfe309f14, stop)
                            if (words(config + 104, 3) != [0x5c62c000, 0x5c52c000, secondary]
                                    or words(config + 124, 8) != published_fields):
                                raise RuntimeError('Native publisher address/geometry mismatch')
                            uc.context_restore(retained_writer_context)
                            publisher_result = {
                                'native_pool_getter': '0xfe2cedbc',
                                'native_pool_indices': [2, 3],
                                'native_ring_getter': '0xfe26dad4',
                                'supplied_ring_index': 2,
                                'native_pool_statuses_after_get': [1, 1],
                                'packet_primary_offset': 24,
                                'packet_secondary_offset': 32,
                                'native_publisher': '0xfe309f14',
                                'config_primary_offset': 104,
                                'config_secondary_offset': 112,
                                'final_config_address_fields_supplied_directly': False,
                                'upstream_pool_and_ring_storage_supplied': True,
                                'published_geometry_preserved': True,
                                'logger_continuations': ['0xfe2ceeb2', '0xfe2ceeb2', '0xfe26daee']}
                        else:
                            put(config + 104, 0x5c62c000)
                            put(config + 112, secondary)
                        put(driver + 184, 0xdbdbdbdb)
                        run(geometry_stop, address_stop)
                        primary_out = words(driver + 180, 1)[0]
                        secondary_out = words(driver + 184, 1)[0]
                        enabled = words(driver + 140, 1)[0]
                        if (primary_out != 0x5c62c000
                                or secondary_out != (secondary or 0xdbdbdbdb)
                                or enabled != int(bool(secondary))
                                or words(driver + 188, 2) != [0, 0]
                                or words(driver + 148, 5) != published_fields[:5]
                                or uc.reg_read(UC_ARM_REG_SP) != stack - 32
                                or uc.reg_read(UC_ARM_REG_R0) != words(method_state + 32, 1)[0] + 8
                                or uc.reg_read(UC_ARM_REG_R1) != driver + 124
                                or uc.reg_read(UC_ARM_REG_R2) != 76):
                            raise RuntimeError('Selected address-field propagation mismatch')
                        if (words(driver + 108, 4) != resource_values
                                or words(0x10c528, 4) != [0] * 4):
                            raise RuntimeError('Selected suffix resource transfer mismatch')
                        copy_result = None
                        if selected_parameter_copy:
                            uc.mem_write(0x10c800, bytes([0xdb]) * 88)
                            expected_copy = bytes(uc.mem_read(driver + 124, 76))
                            run(address_stop, address_stop + 4)
                            if (bytes(uc.mem_read(0x10c808, 76)) != expected_copy
                                    or bytes(uc.mem_read(0x10c800, 8)) != bytes([0xdb]) * 8
                                    or bytes(uc.mem_read(0x10c854, 4)) != bytes([0xdb]) * 4
                                    or bytes(uc.mem_read(0x10c858, 8)) != bytes([0xa5]) * 8
                                    or uc.reg_read(UC_ARM_REG_SP) != stack - 32):
                                raise RuntimeError('Native parameter copy or boundary mismatch')
                            copy_result = {
                                'native_binding_slice': [hex(binding_start), hex(binding_start + 8)],
                                'shared_getter': '0xfe3806b4', 'getter_index': 2,
                                'bound_object_pointer_supplied_directly': False,
                                'shared_manager_and_storage_supplied': True,
                                'native_copy_executed': True, 'copied_bytes': 76,
                                'destination_offset': 8,
                                'copied_geometry_u32': words(0x10c800 + 32, 5),
                                'copied_primary_pointer': hex(words(0x10c800 + 64, 1)[0]),
                                'copied_secondary_pointer': hex(words(0x10c800 + 68, 1)[0]),
                                'copied_secondary_enabled': words(0x10c800 + 24, 1)[0],
                                'header_tail_and_outer_guard_preserved': True,
                                'native_frame_retained': True}
                        address_trials.append({
                            'supplied_primary_pointer': hex(0x5c62c000),
                            'supplied_secondary_pointer': hex(secondary),
                            'native_primary_output': hex(primary_out),
                            'native_secondary_output': hex(secondary_out),
                            'secondary_enabled': enabled,
                            'disabled_secondary_retains_poison': secondary == 0,
                            'native_resource_values_transferred_and_cleared': True,
                            'geometry_preserved': True,
                            'stopped_before_copy_call': hex(address_stop),
                            'copy_size': 76})
                        if publisher_result is not None:
                            address_trials[-1]['native_packet_address_publication'] = publisher_result
                        if copy_result is not None:
                            address_trials[-1]['native_parameter_copy'] = copy_result
                    uc.context_restore(saved_context)
                    uc.mem_write(driver, saved_driver)
                    uc.mem_write(0x10c528, saved_resources)
                    writer_calls[:] = saved_calls
                    if publisher_address_fields:
                        uc.mem_write(config, saved_config)
                    else:
                        put(config + 104, saved_primary)
                        put(config + 112, saved_secondary)
                    results[-1]['native_selected_address_trials'] = address_trials
                uc.reg_write(UC_ARM_REG_SP, stack)
                results[-1]['native_selected_writer'] = {
                    'table_row': expected_row, 'method_entry': hex(method),
                    'method_state': hex(method_state), 'native_calls_reached': writer_calls,
                    'logger_continuation': hex(continuation),
                    'configuration_prefix_stopped_before': hex(geometry_stop),
                    'native_selected_table_preserved': True,
                    'published_geometry_preserved': True,
                    'supplied_driver_initialized_and_active': True,
                    'resource_slots_consumed_before_boundary': expected_row == 3}
            elif writer_dispatch:
                selector_context, object_address = 0x10c000, 0x10c300
                for offset, value in ((0, 1), (4, 0), (8, 5)):
                    put(selector_context + offset, value)
                put(0x2b324, 19)
                uc.reg_write(UC_ARM_REG_R0, selector_context)
                run(0xfe1c6a40, 0xfe3ce0fc)
                logger_continuations = [0xfe248a12, 0xfe248b1e, 0xfe2489d2]
                for index, continuation in enumerate(logger_continuations):
                    if uc.reg_read(UC_ARM_REG_LR) & ~1 != continuation:
                        raise RuntimeError('Unexpected selector logger continuation')
                    run(continuation, stop if index == 2 else 0xfe3ce0fc)
                table = 0xfea559f4 + 3 * 72
                if words(0x27258, 3) != [table, 3, 0] or words(table + 48, 1) != [0xfe28d8dd]:
                    raise RuntimeError('Wrong native configuration table publication')
                # Explicit initialized driver/resource/ancillary configuration
                # fixtures. Published geometry words are left untouched.
                put(0x2f244, 1)
                put(0x2f244 + 44, driver)
                put(0x6b580, 0x10b400)
                put(0x2b32c + 24, 0x10c500)
                resource_values = [0x110, 0x220, 0x330, 0x440]
                uc.mem_write(0x10c528, struct.pack('<4I', *resource_values))
                put(config + 12, 0x10c200)
                put(config + 28, 0x10c240)
                signature = words(0xfea517ec, 1)[0]
                put(object_address, signature)
                # Same selected method, but inactive driver: native early return
                # must preserve the block and skip all resource/geometry setup.
                inactive_marker = b'\xdb' * 0x120
                uc.mem_write(driver, inactive_marker)
                uc.reg_write(UC_ARM_REG_SP, stack)
                uc.reg_write(UC_ARM_REG_LR, stop | 1)
                uc.reg_write(UC_ARM_REG_R0, object_address)
                run(0xfe30a6cc, 0xfe30a6f4)
                disabled_calls = writer_calls[3:]
                if (disabled_calls != ['0xfe30a6cc', '0xfe1c6c3e', '0xfe28d8dc']
                        or bytes(uc.mem_read(driver, 0x120)) != inactive_marker
                        or words(0x10c528, 4) != resource_values
                        or uc.reg_read(UC_ARM_REG_SP) != stack - 8):
                    raise RuntimeError('Inactive writer unexpectedly configured the driver')
                del writer_calls[3:]
                put(0x2f244 + 12, 1)
                uc.reg_write(UC_ARM_REG_SP, stack)
                uc.reg_write(UC_ARM_REG_LR, stop | 1)
                uc.reg_write(UC_ARM_REG_R0, object_address)
                run(0xfe30a6cc, 0xfe3ce0fc)
                if uc.reg_read(UC_ARM_REG_LR) & ~1 != 0xfe28d908:
                    raise RuntimeError('Configuration did not enter native mode-3 method')
                run(0xfe28d908, 0xfe28da36)
                expected_calls = [hex(a) for a in (
                    0xfe1c6a40, 0xfe2489e2, 0xfe2489c0, 0xfe30a6cc,
                    0xfe1c6c3e, 0xfe28d8dc, 0xfe3d88c2,
                    0xfe3d881c, 0xfe3d881c, 0xfe3d881c, 0xfe3d881c, 0xfe2cfb24)]
                if (writer_calls != expected_calls or words(driver + 108, 4) != resource_values
                        or words(0x10c528, 4) != [0, 0, 0, 0]
                        or uc.reg_read(UC_ARM_REG_SP) != stack - 32):
                    raise RuntimeError('Native writer dispatch/resource preparation mismatch')
                uc.reg_write(UC_ARM_REG_SP, stack)
            else:
                uc.reg_write(UC_ARM_REG_R4, config)
                uc.reg_write(UC_ARM_REG_R1, driver)
                uc.reg_write(UC_ARM_REG_R8, 0)
                run(0xfe28d9f6, 0xfe28da36)
            native_fields = words(driver + 148, 5)
            if words(driver + 144, 1) != [1] or native_fields != published_fields[:5]:
                raise RuntimeError('Writer did not consume the published geometry')
            uc.reg_write(UC_ARM_REG_R4, driver + 144)
            run(0xfe83952c, 0xfe839536)
            bits = uc.reg_read(UC_ARM_REG_R7)
            # Explicit scratch/state fixtures; no native initializer or MMIO.
            uc.mem_write(stack + 4, bytes(48))
            put(state + 28, 1)
            put(0x1ac40a4, 0x200000)
            uc.reg_write(UC_ARM_REG_R5, state)
            run(0xfe83954e, 0xfe839560)
            descriptor = uc.reg_read(UC_ARM_REG_R1)
            pitch, yb = words(descriptor + 24, 1)[0], words(descriptor + 32, 1)[0]
            packing, flag, width, height, route = native_fields
            if (bits != (16 if flag else 14) or pitch != (width * bits) >> 3
                    or yb != height - 1 or uc.reg_read(UC_ARM_REG_R0) != 1):
                raise RuntimeError('Writer geometry arithmetic mismatch')
            run(0x8000c67e, 0x8000c700)
            packed = words(uc.reg_read(UC_ARM_REG_SP), 8)
            size_word = (pitch | (yb << 16)) & 0x7ffffffe
            if packed != [0, size_word, 0, 0, 0, 0, 0, 0] or (
                    packed[1] & 0xffff, packed[1] >> 16) != (pitch, yb):
                raise RuntimeError('Published geometry truncated in native packer')
            results[-1]['native_writer_geometry'] = {
                'channel': 1, 'packing_selector': packing, 'format_flag': flag,
                'width': width, 'height': height, 'route': route,
                'row_bit_multiplier': bits, 'line_bytes': pitch,
                'height_minus_one': yb, 'packed_yb_xb': hex(packed[1]),
                'published_geometry_preserved': True}
            if writer_dispatch:
                results[-1]['native_writer_dispatch'] = {
                    'native_calls_reached': writer_calls,
                    'resource_fixture_values_transferred_and_cleared': True,
                    'configuration_frame_retained_at_boundary': True,
                    'inactive_driver_control_calls': disabled_calls,
                    'inactive_driver_preserved_parameter_block_and_resources': True,
                    'supplied_driver_active': 1,
                    'stopped_before': '0xfe28da36'}
    report = {'passed': True, 'main_code_sha256': MAIN_SHA256, 'cases': results,
            'scalar_cpu_model': 'Cortex-A15 (integer division support; not a camera emulator)',
            'producer': '0xfe2ce954', 'geometry_provider': '0xfe2ce600',
            'profile_extractor': '0xfe3161e0', 'logger_executed': False,
            'logger_cut': True, 'profile_and_history_state_supplied': True,
            'original_property_to_profile_binding_validated': property_record is not None,
            'mode_12_special_branch_executed': False, 'pixels_or_lease_validated': False,
            'camera_binding_enabled': False}
    if property_record is not None:
        report.update({'property_record_sha256': PROPERTY_SHA256,
                       'original_properties': original_properties,
                       'native_profile_property_slice': ['0xfe2ce1c2', '0xfe2ce1f6'],
                       'native_bank_publication_slice': ['0xfe2ce166', '0xfe2ce1c2'],
                       'continuous_post_allocation_execution': True,
                       'native_bank_pointer_count': 16,
                       'registry_and_history_state_supplied': True,
                       'profile_and_history_state_supplied': False,
                       'live_profile_selection_validated': False,
                       'entire_hist_initializer_executed': False, 'allocation_executed': False})
    if alternate_geometry:
        report.update({'alternate_geometry_executed': True,
                       'profile_extractor': '0xfe479d3c',
                       'native_parameter_setter': '0xfe2ce2c0',
                       'native_table_selector': '0xfe49e0fc',
                       'native_arm_memcpy_executed': True,
                       'supplied_context_fields': {'frame_key': 7, 'state_4': 0,
                           'state_8': 0, 'state_16': 0, 'state_20': 0,
                           'selector_36': 99, 'state_44': 0, 'direct_branch_56': 0,
                           'state_3956': 0},
                       'live_mode_to_menu_mapping_validated': False})
    if publish_history:
        report.update({'native_source_row_publication_slice': ['0xfe0feac8', '0xfe0feae0'],
                       'native_history_commit': '0xfe4180d0',
                       'history_context_parameters_supplied_by_host': False,
                       'upstream_parameter_row_supplied': True,
                       'temporary_state_outside_published_row_supplied': True,
                       'registry_and_history_state_supplied': False,
                       'registry_and_initial_history_manager_state_supplied': True,
                       'entire_upstream_source_publisher_executed': False,
                       'sensor_frame_identity_validated': False})
    if movie_property:
        report.pop('supplied_context_fields')
        report.update({'native_movie_property_dispatch_entry': '0xfe3c6e2a',
                       'native_movie_property_case': '0xfe3c8532',
                       'native_movie_property_stop': '0xfe3c88b0',
                       'movie_property_logger_cut': '0xfe3c8758',
                       'movie_property_logger_resume': '0xfe3c875c',
                       'upstream_parameter_row_supplied': False,
                       'unmodified_upstream_row_fields_zero_supplied': True,
                       'upstream_movie_row_selection_supplied': True,
                       'supplied_callback_gate': 0, 'supplied_owner_state_656': 0,
                       'property_messages_supplied_not_camera_observations': True,
                       'profile_extractor': 'case-dependent; see profile_extractors_executed',
                       'profile_extractors_executed': ['0xfe479d3c', '0xfe3161e0']})
    if select_movie_row:
        report.update({'native_view_selector': '0xfe3c67fe',
                       'native_fixed_movie_case': '0xfe3c8f2c',
                       'upstream_movie_row_selection_supplied': False,
                       'initial_source_row_supplied': 0,
                       'view_selector_logger_cut_resume': ['0xfe3c681a', '0xfe3c681e'],
                       'fixed_movie_logger_cut_resume': ['0xfe3c8f40', '0xfe3c8f44'],
                       'supplied_owner_state_152': 0,
                       'supplied_owner_state_4828': 0,
                       'live_property_delivery_validated': False})
    if writer_geometry:
        report.update({'conditional_mode_3_writer_geometry_executed': True,
                       'native_writer_configuration_slice': ['0xfe28d9f6', '0xfe28da36'],
                       'geometry_fields_supplied_after_publication': False,
                       'descriptor_scratch_and_shadow_supplied': True,
                       'live_writer_method_selection_validated': False,
                       'native_raw_initializer_executed': False,
                       'physical_stores_executed': False,
                       'driver_alias_delta': '0x7e7473e0'})
    if writer_dispatch:
        report.update({'native_writer_selector_and_dispatch_executed': True,
                       'supplied_writer_selector_context': {'0': 1, '4': 0, '8': 5},
                       'writer_method_table': '0xfea55acc',
                       'native_writer_method_entry': '0xfe28d8dc',
                       'writer_call_target_and_driver_register_supplied': False,
                       'initial_driver_and_resource_state_supplied': True,
                       'writer_logger_continuations': ['0xfe248a12', '0xfe248b1e',
                                                       '0xfe2489d2', '0xfe28d908']})
    if selector_history:
        report.update({'native_current_history_to_selector_binding_executed': True,
                       'history_record_pointer_supplied_to_object_by_host': False,
                       'native_history_binding_caller_slices': [['0xfe2b8b64', '0xfe2b8b6a'],
                                                               ['0xfe2b8bb2', '0xfe2b8bc0']],
                       'native_parameter_binding_stop': '0xfe30a04c',
                       'binder_frame_retained_before_consumer_slice': True,
                       'initial_objects_and_auxiliary_pointer_supplied': True,
                       'unmodified_upstream_row_fields_zero_supplied': True,
                       'live_writer_method_selection_validated': False,
                       'selected_mode_methods_executed': False})
    if initialize_mode_rows:
        report.update({'native_mode_row_initialization_executed': True,
                       'native_mode_row_initialization_slices': [['0xfe0d3dd8', '0xfe0d3de4'],
                                                               ['0xfe0d3de8', '0xfe0d3f60']],
                       'intervening_helper_not_executed': '0xfe0feaa4',
                       'written_mode_row_fields_supplied_by_host': False,
                       'unmodified_upstream_row_fields_zero_supplied': False,
                       'entire_owner_constructor_executed': False})
    if selected_writer:
        report.update({'initialized_history_selected_writer_prefix_executed': True,
                       'selected_mode_methods_executed': True,
                       'entire_selected_configuration_methods_executed': False,
                       'writer_method_or_selector_context_supplied_directly': False,
                       'geometry_fields_supplied_after_publication': False,
                       'initial_driver_resources_and_ancillary_pointers_supplied': True,
                       'descriptor_scratch_and_shadow_supplied': True,
                       'native_raw_initializer_executed': False,
                       'physical_stores_executed': False,
                       'driver_alias_delta': '0x7e7473e0'})
    if selected_address_fields:
        report.update({'selected_address_field_controls_executed': True,
                       'address_trial_pointers_supplied': True,
                       'address_fields_live_buffer_identity_validated': False,
                       'downstream_76_byte_copy_executed': False})
    if selected_parameter_copy:
        report.update({'selected_parameter_binding_and_copy_executed': True,
                       'shared_parameter_allocator_executed': False,
                       'downstream_76_byte_copy_executed': True})
    if publisher_address_fields:
        report.update({'native_pool_ring_packet_address_publication_executed': True,
                       'upstream_pool_ring_inputs_supplied': True,
                       'final_configuration_address_fields_supplied_directly': False,
                       'native_pool_allocator_executed': False})
    if evf_owner_flags:
        report.update({'native_evf_owner_flags_from_initialized_history_executed':True,
                       'evf_owner_flag_outputs_supplied_by_host':False,
                       'evf_handler_slices_only':True,
                       'physical_frame_completion_or_lifetime_validated':False})
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    parser.add_argument('--property-record', type=Path)
    parser.add_argument('--alternate-geometry', action='store_true')
    parser.add_argument('--publish-history', action='store_true')
    parser.add_argument('--movie-property', action='store_true')
    parser.add_argument('--select-movie-row', action='store_true')
    parser.add_argument('--writer-geometry', action='store_true')
    parser.add_argument('--writer-dispatch', action='store_true')
    parser.add_argument('--selector-history', action='store_true')
    parser.add_argument('--initialize-mode-rows', action='store_true')
    parser.add_argument('--selected-writer', action='store_true')
    parser.add_argument('--selected-address-fields', action='store_true')
    parser.add_argument('--selected-parameter-copy', action='store_true')
    parser.add_argument('--publisher-address-fields', action='store_true')
    parser.add_argument('--evf-owner-flags', action='store_true')
    args = parser.parse_args()
    properties = args.property_record.read_bytes() if args.property_record else None
    print(json.dumps(probe(args.main_record.read_bytes(), property_record=properties,
                           alternate_geometry=args.alternate_geometry,
                           publish_history=args.publish_history,
                           movie_property=args.movie_property,
                           select_movie_row=args.select_movie_row,
                           writer_geometry=args.writer_geometry,
                           writer_dispatch=args.writer_dispatch,
                           selector_history=args.selector_history,
                           initialize_mode_rows=args.initialize_mode_rows,
                           selected_writer=args.selected_writer,
                           selected_address_fields=args.selected_address_fields,
                           selected_parameter_copy=args.selected_parameter_copy,
                           publisher_address_fields=args.publisher_address_fields,
                           evf_owner_flags=args.evf_owner_flags), indent=2))


if __name__ == '__main__':
    main()
