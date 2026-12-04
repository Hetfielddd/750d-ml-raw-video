# SPDX-License-Identifier: GPL-2.0-or-later
"""Follow native startup to its property-ready notification wait, without release."""
import struct

from observe_750d_qemu_properties import current_task, registers, require, until_task


def words(remote, address, count):
    require(0x4000 <= address < address+count*4 <= 0x20000000, 'Read outside main RAM')
    return struct.unpack('<' + 'I'*count, remote.read(address, count*4))


def task_name(remote, task):
    # Shared with the upstream DryOS V2 task layout; self/name are checked here.
    task_words = words(remote, task, 21)
    require(task_words[12] == task, 'Task self pointer differs')
    pointer = task_words[9]
    require(0x4000 <= pointer < 0x20000000 or 0x80000800 <= pointer < 0x80009220 or
            0xfe0a0000 <= pointer < 0xfee00000,
            'Task name pointer outside known memory')
    name = remote.read(pointer, 32).split(b'\0')[0].decode('ascii')
    require(name and all(32 <= ord(char) < 127 for char in name), 'Invalid task name')
    return name


def observe(remote):
    signals = []
    descriptor = None
    for mask, pending, name in ((0x10000, 0x2008000, 'init'),
                                (0x8000, 0x2000000, 'SFRead'),
                                (0x2000000, 0, 'RomRead')):
        remote.until(0xfe0da032)
        entry, owner = registers(remote), current_task(remote)
        before = words(remote, entry[0], 9)
        require(entry[1] == mask and task_name(remote, owner) == name,
                'Unexpected native startup signal source')
        require(descriptor in (None, entry[0]), 'Startup descriptor changed')
        descriptor = entry[0]
        after, skipped = until_task(remote, entry[14] & ~1, owner, entry[13])
        control = words(remote, descriptor, 9)
        require(after[0] == 0 and control[7] == 0 and control[8] == pending,
                'Unexpected startup dependency update')
        signals.append({'task': hex(owner), 'task_name': name, 'mask': hex(mask),
                        'pending_before': hex(before[8]), 'pending_after': hex(control[8]),
                        'native_result': hex(after[0]), 'task_and_stack_matched': True,
                        'other_task_hits': skipped})

    remote.until(0xfe0d9f28)
    dispatch, owner = registers(remote), current_task(remote)
    require(task_name(remote, owner) == 'Startup' and dispatch[4] == descriptor and
            dispatch[5] == 0xfe0ce2fb, 'Unexpected first startup callback dispatch')
    callback_sp = dispatch[13]-56
    request, skipped = until_task(remote, 0xfe0ce384, owner, callback_sp)
    require(request[:4] == (1, 20, 0xfe0ce2d9, 2), 'Unexpected property-init registration arguments')
    returned, more = until_task(remote, 0xfe0ce388, owner, callback_sp)
    require(returned[0] == 0, 'Native property-init registration failed')
    global_state = words(remote, 0x500c, 7)
    require(global_state[0] == 0 and global_state[1] != 0 and
            global_state[5:] == (0xfe0ce2d9, 2), 'Unexpected property callback registration state')
    ingress = words(remote, 0x4fa8, 1)[0]
    require(ingress == 0xfe445263, 'Original property event ingress not installed')

    until_task(remote, 0xfe0d9f2a, owner, dispatch[13])
    control = words(remote, descriptor, 9)
    require(control[6:9] == (6, 1, 2), 'Expected startup phase 1 waiting for bit 2')
    table = words(remote, control[5], 18)
    require(table[0:3] == (0x2018000, 0xfe0ce2fb, 0) and
            table[3:6] == (2, 0xfe0ceb15, 0), 'Unexpected native startup phase table')
    waiting, other = until_task(remote, 0xfe0d9ed0, owner, dispatch[13])
    require(waiting[0] == control[3] and waiting[2] == 0,
            'Expected original blocking receive on startup queue')

    # Observe a bounded absence, without setting a ready flag or supplying a message.
    try:
        remote.until(0xfe0ceb14)
    except RuntimeError as error:
        require(str(error).startswith('Timeout before fe0ceb14:'), 'Unexpected continuation failure')
        require(remote.command('z0,fe0ceb14,2') == 'OK', 'Timeout breakpoint removal failed')
    else:
        raise ValueError('Next startup phase unexpectedly entered; review the new path')
    final = words(remote, descriptor, 9)
    require(final[7:9] == (1, 2) and words(remote, 0x500c, 1)[0] == 0,
            'Startup or property-ready state changed')
    task = words(remote, owner, 21)
    require(task[12] == owner and task[5] != 0 and task[7] <= task[20] <= task[7]+task[8]-64,
            'Invalid suspended Startup task context')
    context = words(remote, task[20], 16)
    require(context[4] == task[5] and context[5] == owner and
            context[14] == 0xfe172b3c and context[13] == 0x80003d1d,
            'Startup not suspended in the expected original queue wait')
    running = current_task(remote)
    return {'descriptor': hex(descriptor), 'dependency_signals': signals,
            'initial_phase_callback': '0xfe0ce2fb', 'initial_phase_completed': True,
            'startup_task': hex(owner), 'startup_task_name': 'Startup',
            'property_init_registration': {'arguments': ['0x1', '0x14', '0xfe0ce2d9', '0x2'],
                                           'native_result': hex(returned[0]),
                                           'task_and_stack_matched': True,
                                           'other_task_hits': skipped+more},
            'registered_ready_callback': '0xfe0ce2d9', 'registered_ready_argument': '0x2',
            'registered_property_ingress': {'slot': '0x4fa8', 'callback': hex(ingress)},
            'property_ready_flag': 0, 'phase_count': final[6], 'waiting_phase_index': final[7],
            'pending_mask': hex(final[8]), 'next_callback': hex(table[4]),
            'next_phase_entered_within_socket_bound': False,
            'queue_id': hex(control[3]), 'queue_wait_object': hex(task[5]),
            'saved_context': hex(task[20]), 'saved_pc': hex(context[14]),
            'saved_lr': hex(context[13]), 'queue_wait_task_and_stack_matched': True,
            'queue_wait_other_task_hits': other,
            'running_task_at_stop': {'address': hex(running), 'name': task_name(remote, running)},
            'ready_message_supplied_by_host': False, 'ready_flag_written_by_host': False,
            'limits': 'Expected bounded notification wait under artificial ROM/property/serial assets. '
                      'Original init/SFRead/RomRead signals complete startup phase 0; Startup waits '
                      'for property readiness bit 2 before FE0CEB14. The external event source and '
                      'why it is absent are not qualified. No timeout proves permanent failure; '
                      'no ready notification, completed boot, GUI, ML or RAW frame is supplied.'}
