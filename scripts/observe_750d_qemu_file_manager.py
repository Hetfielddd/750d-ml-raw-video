# SPDX-License-Identifier: GPL-2.0-or-later
"""Observe original FileMgr callback replacement and optional virtual SD startup."""
import struct
from observe_750d_qemu_properties import current_task, registers, require, until_task
from observe_750d_qemu_startup_wait import task_name, words


def observe_numbering(remote, fm, descriptor):
    """Follow the original property event and readiness callback; never send one."""
    skipped = 0
    for _ in range(32):
        remote.until(0xfe47dc8c)
        event, owner = registers(remote), current_task(remote)
        require(task_name(remote, owner) == 'FileMgr' and event[0] == fm,
                'Unexpected FileMgr property-event context')
        if event[1] == 0x02040008:
            break
        skipped += 1
        require(remote.command('s').startswith('T05'), 'Property-event entry did not step')
    else:
        raise ValueError('File numbering event not delivered within event bound')
    task = words(remote, owner, 21)
    require(task[7] <= event[13]-32 < event[13] <= task[7]+task[8],
            'FileMgr property event outside task stack')
    require(0x40000000 <= event[2] <= 0x5ffffffc and
            struct.unpack('<I', remote.read(event[2], 4))[0] == 0,
            'Original numbering event did not carry the owned zero scalar')
    frame = event[13]-32
    consumed, _ = until_task(remote, 0xfe47e2aa, owner, frame)
    require(consumed[4:6] == (fm, 0) and words(remote, fm+108, 1)[0] == 0,
            'Native numbering consumer/store differs')
    state_return, _ = until_task(remote, 0xfe47e2b0, owner, frame)
    require(state_return[0] == 0 and words(remote, fm+60, 2) == (0xfe0ce2d9, 0x10),
            'Initial FileMgr callback or native state differs')
    before = words(remote, descriptor, 9)
    require(before[7] == 2 and before[8] & 0x10, 'Initial readiness bit not pending')
    callback, _ = until_task(remote, 0xfe0ce2d8, owner, frame)
    require(callback[:3] == (0x10, 0, 0x24) and callback[14] == 0xfe47e2c3,
            'Numbering consumer did not invoke the original initial callback')
    until_task(remote, 0xfe47e2c2, owner, frame)
    after = words(remote, descriptor, 9)
    require(after[7] == 2 and after[8] == before[8] & ~0x10,
            'Native initial FileMgr notification did not clear only its dependency')
    until_task(remote, 0xfe47e2ca, owner, frame)
    require(words(remote, fm+60, 2) == (0, 0), 'Native callback fields were not cleared')
    return {'id': '0x2040008', 'owned_scalar': 0, 'task': hex(owner),
            'event_entry': '0xfe47dc8c', 'other_property_events': skipped,
            'consumer_store': '0xfe47e2a8', 'native_state_result': 0,
            'callback': '0xfe0ce2d9', 'argument': '0x10',
            'callback_return': '0xfe47e2c2', 'task_and_stack_matched': True,
            'pending_before': hex(before[8]), 'pending_after': hex(after[8]),
            'initial_dependency_cleared_natively': True, 'callback_fields_cleared_natively': True}


def observe(remote, runtime, startup_owner, dispatch, descriptor, output, media, file_number=False,
            storage_choice=None, movie_created=None):
    frame = dispatch[13]-184
    entry, _ = until_task(remote, 0xfe0ceb90, startup_owner, frame)
    arguments = words(remote, entry[13], 5)
    require(entry[:4] == (36, 25, 0x4574, 0xfe1f7a3f) and
            arguments == (0xfe1f7707, 0xfe1f772b, 0xfe1f7b0f, 0xfe0ce2d9, 0x10),
            'Unexpected native FileMgr registration arguments')
    require(words(remote, 0x4fa4, 1)[0] == 0, 'FileMgr already registered before this initializer')
    returned, _ = until_task(remote, 0xfe0ceb94, startup_owner, frame)
    fm = words(remote, 0x4fa4, 1)[0]
    require(returned[0] == 0 and words(remote, fm+60, 2) == (0xfe0ce2d9, 0x10),
            'FileMgr did not register the initial readiness callback')
    movie = None
    if movie_created is not None:
        from observe_750d_qemu_movie_source import consumer
        movie = consumer(remote, movie_created)
    numbering = observe_numbering(remote, fm, descriptor) if file_number else None
    watched = fm+64
    require(remote.command(f'Z2,{watched:x},4') == 'OK', 'FileMgr write-watchpoint setup failed')
    try:
        stop = remote.command('c')
        require(stop.startswith('T05') and f'watch:{watched:08x};' in stop,
                'Expected FileMgr callback-argument write watchpoint')
        hit, actor = registers(remote), current_task(remote)
        require(hit[15] == 0xfe47faa0 and hit[4:7] == (0xfe0ce2d9, 0x400000, fm) and
                words(remote, watched, 1)[0] == (0 if file_number else 0x10),
                'Unexpected writer or watchpoint did not stop before the store')
        pending_at_update = words(remote, descriptor, 9)
        require(pending_at_update[7] == 2 and bool(pending_at_update[8] & 0x10) != file_number,
                'Unexpected initial FileMgr dependency at callback replacement')
        actor_name = task_name(remote, actor)
        require(actor_name == 'FileMgr', 'Callback replacement did not execute in FileMgr')
        actor_task = words(remote, actor, 21)
        require(actor_task[7] <= hit[13] <= actor_task[7]+actor_task[8]-32,
                'FileMgr callback writer outside its task stack')
        caller = words(remote, hit[13]+28, 1)[0] & ~1
    except TimeoutError:
        remote.sock.sendall(b'\x03')
        remote.receive()
        raise ValueError('FileMgr callback watchpoint was not reached within the socket bound')
    finally:
        require(remote.command(f'z2,{watched:x},4') == 'OK', 'FileMgr watchpoint removal failed')
    require(remote.command('s').startswith('T05'), 'Original callback replacement did not step')
    require(words(remote, fm+60, 2) == (0xfe0ce2d9, 0x400000), 'Native callback store differs')

    marker = (b'ERROR SD_DeviceCreate' if media == 'absent' else
              b'[FSU] Attach SC' if media == 'fat16' else b'Name: QEMU! Size: 64')
    resource = None
    if storage_choice is not None:
        from observe_750d_qemu_resource_manager import observe as observe_resource
        resource = observe_resource(remote, descriptor, storage_choice, movie_created is not None)
    else:
        remote.run_until_uart(output/'uart.log', marker)
    uart = (output/'uart.log').read_bytes()
    recognized = b'Name: QEMU! Size: 64' in uart
    mapped = b'efat_map_filesys 2048' in uart
    attached = b'[FSU] Attach SC' in uart
    if resource is None:
        require(recognized == (media != 'absent'), 'Unexpected SD identification result')
    if media == 'fat16' and resource is None:
        require(mapped and attached, 'Native FAT volume mapping/attachment not observed')
    elif media == 'blank':
        require(not mapped, 'Blank SD unexpectedly mapped the FAT fixture partition')
    control = words(remote, descriptor, 9)
    require(control[7] == 2 and control[8] != 0, 'Startup no longer has the expected pending stage')
    require(not file_number or not control[8] & 0x10,
            'Initial FileMgr dependency became pending again')
    slots = []
    for index in range(3):
        fields = words(remote, fm+200+104*index, 9)
        slots.append({'index': index, 'configured_word_200': hex(fields[0]),
                      'present_word_204': hex(fields[1]), 'gate_word_208': hex(fields[2]),
                      'completion_word_232': hex(fields[8]),
                      'local_predicate_would_block': bool(fields[0] and fields[1] and
                                                          not fields[2] and not fields[8])})
    return {'runtime_preparation': runtime,
            'registration': {'task': hex(startup_owner), 'native_result': hex(returned[0]),
                             'object': hex(fm), 'callback': '0xfe0ce2d9', 'argument': '0x10',
                             'task_and_stack_matched': True},
            'file_numbering': numbering,
            'movie_source_consumer': movie,
            'resource_readiness': resource,
            'native_callback_update': {'watched_address': hex(watched), 'stop_pc': hex(hit[15]),
                                       'task': hex(actor), 'task_name': actor_name,
                                       'saved_caller_return': hex(caller),
                                       'old_argument': '0x0' if file_number else '0x10',
                                       'new_argument': '0x400000',
                                       'startup_pending_mask_at_update': hex(pending_at_update[8]),
                                       'task_stack_matched': True,
                                       'original_store_single_stepped': True},
            'virtual_sd': {'choice': media, 'native_64mib_identification': recognized,
                           'uart_marker_observation_complete': resource is None,
                           'native_partition_mapping': mapped, 'native_filesystem_attach_marker': attached,
                           'native_missing_card_error': b'ERROR SD_DeviceCreate' in uart},
            'startup_at_stop': {'wait_index': control[7], 'pending_mask': hex(control[8])},
            'drive_predicate_snapshot': slots,
            'host_callback_or_notification_written': False, 'host_scheduler_yield_supplied': False,
            'limits': 'Original FileMgr callback registration and replacement are observed. '
                      'An optional owned numbering scalar qualifies only the initial bit-0x10 '
                      'notification; it is not a recovered camera setting or complete readiness. '
                      'Optional owned SD data establishes only the stated identification '
                      'and filesystem startup markers. No completed catalog, file write/readback, '
                      'complete Startup gate release, GUI, ML, sensor or RAW recording is established.'}
