# SPDX-License-Identifier: GPL-2.0-or-later
"""Observe original FileMgr callback replacement and optional virtual SD startup."""
from observe_750d_qemu_properties import current_task, registers, require, until_task
from observe_750d_qemu_startup_wait import task_name, words


def observe(remote, runtime, startup_owner, dispatch, descriptor, output, media):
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
    watched = fm+64
    require(remote.command(f'Z2,{watched:x},4') == 'OK', 'FileMgr write-watchpoint setup failed')
    try:
        stop = remote.command('c')
        require(stop.startswith('T05') and f'watch:{watched:08x};' in stop,
                'Expected FileMgr callback-argument write watchpoint')
        hit, actor = registers(remote), current_task(remote)
        require(hit[15] == 0xfe47faa0 and hit[4:7] == (0xfe0ce2d9, 0x400000, fm) and
                words(remote, watched, 1)[0] == 0x10,
                'Unexpected writer or watchpoint did not stop before the store')
        pending_at_update = words(remote, descriptor, 9)
        require(pending_at_update[7] == 2 and pending_at_update[8] & 0x10,
                'Initial FileMgr dependency no longer pending at callback replacement')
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
    remote.run_until_uart(output/'uart.log', marker)
    uart = (output/'uart.log').read_bytes()
    recognized = b'Name: QEMU! Size: 64' in uart
    mapped = b'efat_map_filesys 2048' in uart
    attached = b'[FSU] Attach SC' in uart
    require(recognized == (media != 'absent'), 'Unexpected SD identification result')
    if media == 'fat16':
        require(mapped and attached, 'Native FAT volume mapping/attachment not observed')
    elif media == 'blank':
        require(not mapped, 'Blank SD unexpectedly mapped the FAT fixture partition')
    control = words(remote, descriptor, 9)
    require(control[7] == 2 and control[8] != 0, 'Startup no longer has the expected pending stage')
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
            'native_callback_update': {'watched_address': hex(watched), 'stop_pc': hex(hit[15]),
                                       'task': hex(actor), 'task_name': actor_name,
                                       'saved_caller_return': hex(caller),
                                       'old_argument': '0x10', 'new_argument': '0x400000',
                                       'startup_pending_mask_at_update': hex(pending_at_update[8]),
                                       'task_stack_matched': True,
                                       'original_store_single_stepped': True},
            'virtual_sd': {'choice': media, 'native_64mib_identification': recognized,
                           'native_partition_mapping': mapped, 'native_filesystem_attach_marker': attached,
                           'native_missing_card_error': b'ERROR SD_DeviceCreate' in uart},
            'startup_at_stop': {'wait_index': control[7], 'pending_mask': hex(control[8])},
            'drive_predicate_snapshot': slots,
            'host_callback_or_notification_written': False, 'host_scheduler_yield_supplied': False,
            'limits': 'Original FileMgr callback registration and replacement are observed, not '
                      'repaired. Optional owned SD data establishes only the stated identification '
                      'and filesystem startup markers. No completed catalog, file write/readback, '
                      'startup gate release, GUI, ML, sensor or RAW recording is established.'}
