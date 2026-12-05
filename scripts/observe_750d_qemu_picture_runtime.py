# SPDX-License-Identifier: GPL-2.0-or-later
"""Original image-processing consumer with four declared virtual runtime fields."""
from observe_750d_qemu_properties import current_task, registers, require, until_task
from observe_750d_qemu_startup_wait import task_name, words


def read_value(remote, entry, returned, owner, values):
    require(returned[0] == 0 and current_task(remote) == owner and
            returned[13] == entry[13], 'Native runtime getter did not return in its frame')
    pointer = words(remote, entry[1], 1)[0]
    size = words(remote, entry[2], 1)[0]
    require(size == len(values[entry[0]]) and 0x40000000 <= pointer < pointer+size <= 0x60000000,
            'Unexpected runtime field location or size')
    actual = remote.read(pointer, size)
    require(actual == values[entry[0]], 'Native runtime field differs from owned fixture')
    return {'id': hex(entry[0]), 'task': hex(owner), 'caller': hex(entry[14] & ~1),
            'native_result': hex(returned[0]), 'pointer': hex(pointer), 'bytes': size,
            'owned_value_hex': actual.hex(), 'task_and_stack_matched': True}


def observe(remote, first_entry, first_return, handshake, values, phase_hook=None):
    handshake = dict(handshake)
    handshake.pop('stop', None)
    handshake['checkpoint'] = 'Native readiness publication before subsequent runtime consumer'
    owner = current_task(remote)
    require(first_entry[0] == 0x02000002 and first_return[15] == 0xfe15b276 and
            task_name(remote, owner) == 'PropMgr', 'Unexpected first runtime consumer')
    rows = [read_value(remote, first_entry, first_return, owner, values)]
    stored, skipped = until_task(remote, 0xfe15b280, owner, first_entry[13])
    state = stored[7]
    require(words(remote, state+4, 1)[0] == 3 and stored[6] == 3,
            'Original selector store or incoming selection differs')
    for ident, caller in ((0x02050019, 0xfe15b296), (0x0205001a, 0xfe15b2aa),
                          (0x02050036, 0xfe15b2bc)):
        remote.until(0xfe446d6a)
        entry = registers(remote)
        require(current_task(remote) == owner and entry[13] == first_entry[13] and
                entry[0] == ident and entry[14] & ~1 == caller,
                'Unexpected runtime getter sequence or caller frame')
        returned, _ = until_task(remote, caller, owner, entry[13])
        rows.append(read_value(remote, entry, returned, owner, values))
    until_task(remote, 0xfe15b2c2, owner, first_entry[13])
    require(words(remote, state+4, 1)[0] == 3 and words(remote, state+40, 1)[0] == 0,
            'Original runtime scalar stores differ from fixture')

    remote.until(0xfe0ceb14)
    dispatch, startup_owner = registers(remote), current_task(remote)
    descriptor = int(handshake['startup_descriptor'], 16)
    require(task_name(remote, startup_owner) == 'Startup' and dispatch[4] == descriptor and
            dispatch[5] == 0xfe0ceb15 and dispatch[14] & ~1 == 0xfe0d9f2a,
            'Next callback did not arrive through original Startup dispatcher')
    task = words(remote, startup_owner, 21)
    require(task[7] <= dispatch[13] < task[7]+task[8], 'Startup dispatch outside its stack')
    control = words(remote, descriptor, 9)
    require(control[6:9] == (6, 2, 0x20420110) and words(remote, 0x500c, 1)[0] == 1,
            'Unexpected next startup dependency state')
    if phase_hook is not None:
        runtime = {'native_handshake': handshake, 'runtime_reads': rows,
                   'native_consumer_state': hex(state),
                   'native_scalar_stores_matched': True,
                   'startup_callback_entry': {'task': hex(startup_owner), 'pc': hex(dispatch[15]),
                                              'descriptor': hex(descriptor), 'callback_index': 1,
                                              'original_dispatcher_matched': True}}
        return phase_hook(remote, runtime, startup_owner, dispatch, descriptor)
    until_task(remote, 0xfe0d9f2a, startup_owner, dispatch[13])
    waiting, _ = until_task(remote, 0xfe0d9ed0, startup_owner, dispatch[13])
    require(waiting[0] == control[3] and waiting[2] == 0, 'Expected next original queue receive')
    require(words(remote, control[5]+24, 3)[1] == 0xfe0cef87, 'Unexpected next startup callback')
    try:
        remote.until(0xfe0cef86)
    except RuntimeError as error:
        require(str(error).startswith('Timeout before fe0cef86:'), 'Unexpected later startup failure')
        require(remote.command('z0,fe0cef86,2') == 'OK', 'Later-wait breakpoint removal failed')
    else:
        raise ValueError('Next callback unexpectedly entered; review the new path')
    later = words(remote, descriptor, 9)
    require(later[7:9] == (2, 0x10), 'Unexpected remaining startup dependency')
    task = words(remote, startup_owner, 21)
    require(task[5] != 0 and task[7] <= task[20] <= task[7]+task[8]-64,
            'Invalid later Startup wait context')
    context = words(remote, task[20], 16)
    require(context[4:6] == (task[5], startup_owner) and context[14] == 0xfe172b3c and
            context[13] == 0x80003d1d, 'Startup not suspended in the next queue wait')
    return {'native_handshake': handshake, 'runtime_reads': rows,
            'native_consumer_stores': {'state': hex(state), 'selector_offset': 4, 'selector_value': 3,
                                       'control_offset': 40, 'control_value': 0,
                                       'task_and_stack_matched': True, 'other_task_hits': skipped},
            'startup_dispatch': {'task': hex(startup_owner), 'task_name': 'Startup',
                                 'descriptor': hex(descriptor), 'callback': '0xfe0ceb15',
                                 'callback_index': 1, 'entry_pc': hex(dispatch[15]),
                                 'return_to_dispatcher': hex(dispatch[14] & ~1),
                                 'next_wait_index': control[7], 'pending_mask': hex(control[8]),
                                 'entered_through_original_dispatcher': True,
                                 'callback_completed_with_task_and_stack_match': True},
            'later_wait': {'wait_index': later[7], 'pending_mask': hex(later[8]),
                           'next_callback': '0xfe0cef87', 'queue_wait_object': hex(task[5]),
                           'saved_context': hex(task[20]), 'task_and_context_matched': True,
                           'next_callback_entered_within_socket_bound': False},
            'guest_getter_outputs_written_by_host': False,
            'limits': 'Four owned runtime values satisfy this reviewed software consumer under '
                      'artificial packages, line state and a generic virtual peer. No restored camera '
                      'settings/calibration or semantic equivalence is claimed. Startup callback '
                      'index 1 enters and returns natively; a later bounded wait retains dependency '
                      'bit 0x10. No complete boot, capture preparation, GUI, ML or RAW is established.'}
