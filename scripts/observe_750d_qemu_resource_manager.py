# SPDX-License-Identifier: GPL-2.0-or-later
"""Observe native storage publication and a bounded resource-readiness boundary."""
import struct
from observe_750d_qemu_properties import current_task, registers, require, until_task
from observe_750d_qemu_startup_wait import words, task_name


def observe(remote, descriptor, choice, movie_source=False):
    # These payloads originate in the native filesystem/resource code for our
    # owned FAT16 image. The raw return is recorded, not classified as success.
    expected = ((0x02010007, 2048, 'FileMgr', 0xfe47e9ec),
                (0x02010001, 100, 'FileMgr', 0xfe47e9f8),
                (0x02010011, 101, 'FileMgr', 0xfe47ea04),
                (0x02010016, 0xffffffff, 'FileMgr', 0xfe47ea10),
                (0x0201000a, 0x7db5, 'RscMgr', 0xfe108644),
                (0x02010004, 0, 'RscMgr', 0xfe108702))
    rows, skipped = [], 0
    require(remote.command('Z0,fe52fa48,2') == 'OK', 'Assert guard setup failed')
    try:
        for _ in range(64):
            remote.until(0xfe445206)
            entry, owner = registers(remote), current_task(remote)
            if not 0x02010000 <= entry[0] < 0x02020000:
                skipped += 1
                require(remote.command('s').startswith('T05'), 'Property writer did not step')
                continue
            ident, value, name, caller = expected[len(rows)]
            require(entry[0] == ident and entry[2] == 4 and entry[14] & ~1 == caller and
                    task_name(remote, owner) == name, 'Unexpected storage publication sequence')
            task = words(remote, owner, 21)
            require(task[7] <= entry[13] <= task[7]+task[8]-32,
                    'Storage writer outside native task stack')
            require(0x4000 <= entry[1] <= 0x5ffffffc and
                    struct.unpack('<I', remote.read(entry[1], 4))[0] == value,
                    'Native storage publication differs from controlled image')
            returned, _ = until_task(remote, caller, owner, entry[13])
            rows.append({'id': hex(ident), 'bytes': 4, 'native_value': hex(value),
                         'task': name, 'caller_return': hex(caller),
                         'native_return_uninterpreted': hex(returned[0]),
                         'task_and_stack_matched': True})
            if len(rows) == len(expected):
                break
        require(len(rows) == 6, 'Storage publication observation bound reached')
        obj = words(remote, 0x4be0, 1)[0]
        handles = words(remote, obj+16, 4)
        sd = words(remote, handles[1], 9)
        require(sd[0] == 0xfed53891 and sd[1] == (0x3f if choice == 'zero' else 0x0d) and
                sd[2] == 0 and sd[4] == (2048 if choice == 'zero' else 0),
                'Unexpected native SHOOTSTORAGE flags or cluster-size propagation')
        require(words(remote, obj+184, 2) == (0xfe0ce2d9, 0x20000),
                'Unexpected pending resource callback')
        remote.until(0xfe105042)
        gate, owner = registers(remote), current_task(remote)
        require(task_name(remote, owner) == 'RscMgr' and gate[4:6] == (obj, 1) and
                gate[0] == (0 if choice == 'zero' else 1),
                'Unexpected original storage aggregate predicate result')
        task = words(remote, owner, 21)
        require(task[7] <= gate[13] <= task[7]+task[8]-32, 'Resource gate outside task stack')
        if choice == 'absent':
            until_task(remote, 0xfe1053ec, owner, gate[13])
            until_task(remote, 0xfe105982, owner, gate[13])
            boundary = {'kind': 'original_early_return', 'pc': '0xfe105982',
                        'initial_callback_retained': True}
        else:
            producer = None
            if movie_source:
                produced, _ = until_task(remote, 0xfe105372, owner, gate[13])
                require(produced[:4] == words(remote, obj+424, 4) and produced[2] == 0x51,
                        'Estimated-size call did not load the native movie input words')
                helper, _ = until_task(remote, 0xfe107eac, owner, gate[13])
                require(helper[:4] == produced[:4] and helper[14] == 0xfe105377,
                        'Unexpected original resource estimate helper')
                combined, _ = until_task(remote, 0xfe1d735a, owner, gate[13]-40)
                require(combined[:4] == produced[:4] and combined[14] == 0xfe107ec1,
                        'Unexpected combined-size wrapper input')
                wrapper, _ = until_task(remote, 0xfe1d728e, owner, gate[13]-88)
                require(wrapper[:4] == produced[:4] and wrapper[14] == 0xfe1d7371,
                        'Unexpected estimated-size wrapper input or caller')
                producer = {'load_start': '0xfe10536c', 'call': '0xfe105372',
                            'resource_helper': '0xfe107eac', 'combined_wrapper': '0xfe1d735a',
                            'wrapper': '0xfe1d728e', 'source_object_offset': 424,
                            'scalar_register': 'r2', 'scalar': '0x51',
                            'original_call_and_stack_matched': True}
            remote.until(0xfe1d7122)
            estimate = registers(remote)
            require(current_task(remote) == owner and task[7] <= estimate[0] <= task[7]+task[8]-24,
                    'Estimated-size input outside the original resource task stack')
            original_rate = words(remote, estimate[0]+8, 1)[0]
            rejected, _ = until_task(remote, 0xfe1d71b4, owner, estimate[13]-32)
            require(rejected[4] == estimate[0] and rejected[0] == original_rate == 0x51,
                    f'Unexpected estimated-size rejection branch: ptr {rejected[4]:x}/{estimate[0]:x}, '
                    f'rate {rejected[0]:x}/{original_rate:x}')
            boundary = {'kind': 'before_estimated_size_assert_setup', 'pc': '0xfe1d71b4',
                        'input_rate_scalar': hex(original_rate), 'native_assert_called': False,
                        'source': 'Resource/./EstimatedSize.c', 'source_line_if_continued': 1454}
            if producer is not None:
                require(estimate[13] == wrapper[13]-32 and estimate[0] == wrapper[13]-16,
                        'Original wrapper did not place input words in its own stack frame')
                boundary['native_input_producer'] = producer
        pending = words(remote, descriptor, 9)
        require(pending[7] == 2 and pending[8] & 0x20000 and not pending[8] & 0x10 and
                words(remote, obj+184, 2) == (0xfe0ce2d9, 0x20000),
                'Resource readiness callback unexpectedly completed')
        return {'storage_fixture': choice, 'native_publications': rows,
                'other_property_writes': skipped, 'shootstorage_sd_flags': hex(sd[1]),
                'shootstorage_sd_word_16': hex(sd[4]), 'shootstorage_sd_word_24': hex(sd[6]),
                'aggregate_predicate_result': gate[0], 'task_and_stack_matched': True,
                'stop': boundary, 'pending_mask': hex(pending[8]),
                'host_storage_state_or_notification_written': False,
                'limits': 'Native storage values and a software readiness predicate only. '
                          'The owned zero fields are not recovered camera settings. The populated '
                          'case stops before an unsupported-rate assertion, not after completed '
                          'resource initialization. No FIO write/readback, full boot or RAW.'}
    finally:
        require(remote.command('z0,fe52fa48,2') == 'OK', 'Assert guard removal failed')
