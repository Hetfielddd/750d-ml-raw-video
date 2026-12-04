# SPDX-License-Identifier: GPL-2.0-or-later
"""Follow one actual missing-package error from registration to native abort.

No callback return or property value is supplied. The empty-RING control is
explicit virtual data with no calibration values, prepared before execution.
"""
import struct
from observe_750d_qemu_properties import registers, current_task, require, until_task


def observe(remote, output, empty_ring):
    report = {'ring_fixture': 'empty' if empty_ring else 'absent'}
    remote.until(0xfe44658c)
    entry, task = registers(remote), current_task(remote)
    desc = struct.unpack('<14I', remote.read(entry[0], 56))
    require(desc[0] == 0xfd100000 and desc[13] == 0x02000000, 'Expected first RING constructor')
    selected, _ = until_task(remote, 0xfe4465a0, task, entry[13]-72)
    report['ring_selection'] = {'task':hex(task), 'native_result':hex(selected[0])}
    if empty_ring:
        require(selected[0] == 0xfd100000, 'Empty RING package was not selected')
        returned, _ = until_task(remote, entry[14]&~1, task, entry[13])
        require(returned[0] == 0, 'Empty RING constructor did not return normally')
        report['ring_constructor_return'] = hex(returned[0])
    else:
        require(selected[0] == 7, 'Absent RING package unexpectedly selected')
    remote.until(0xfe44660c)
    failed, owner = registers(remote), current_task(remote)
    desc = struct.unpack('<14I', remote.read(failed[4], 56))
    expected_base, expected_type = (0xfd180000,0x04000000) if empty_ring else (0xfd100000,0x02000000)
    require(desc[0] == expected_base and desc[13] == expected_type and failed[5] == 7,
            'Unexpected first missing-package error source')
    require(failed[0:4] == (1000,0xfe44656f,0xfe44656f,0), 'Unexpected error registration arguments')
    report['error_source'] = {'base':hex(desc[0]), 'first_type':hex(desc[13]),
                              'native_selection_result':hex(failed[5]), 'delay_argument':failed[0]}
    remote.until(0xfe44a3bc)
    timer_entry = registers(remote)
    require(current_task(remote) == owner, 'Timer registration changed owner')
    queued, _ = until_task(remote, 0xfe44a374, owner, timer_entry[13]-56)
    node = queued[4]
    require(0x4000 <= node < 0x20000000-32, 'Unexpected native timer node')
    fields = struct.unpack('<8I', remote.read(node,32))
    require(fields[6:] == (0xfe44656f,0), 'Timer node callback/argument mismatch')
    returned, _ = until_task(remote, 0xfe446610, owner, timer_entry[13])
    require(returned[0] == fields[3]*2, 'Native timer token does not match registered node')
    report['registered_timer'] = {'node':hex(node), 'token':hex(returned[0]),
                                   'due':hex(fields[5]), 'callback':hex(fields[6]), 'argument':hex(fields[7])}
    for _ in range(96):
        remote.until(0xfe446d6a)
        prop = registers(remote)
        if prop[0] == 0x01000010:
            prop_owner = current_task(remote)
            require(prop[14] == 0xfe0ce3b5, 'Unexpected optional-property caller')
            returned, _ = until_task(remote, prop[14]&~1, prop_owner, prop[13])
            require(returned[0] != 0, 'Expected missing optional property')
            require(remote.command('s').startswith('T05'), 'Unexpected branch step result')
            after = registers(remote)
            require(after[15] == 0xfe0ce3e2 and after[13] == prop[13] and current_task(remote) == prop_owner,
                    'Native caller did not skip the optional field')
            report['optional_property'] = {'id':'0x1000010', 'native_result':hex(returned[0]),
                                           'caller_return':'0xfe0ce3b4', 'actual_next_pc':hex(after[15]),
                                           'task_and_stack_matched':True, 'value_supplied':False}
            break
        require(remote.command('s').startswith('T05'), 'Unexpected non-target property step')
    else:
        raise ValueError('Optional property call not observed')
    for _ in range(64):
        remote.until(0xfe44a4c4)
        dispatch = registers(remote)
        if dispatch[0] == node:
            dispatched_fields = struct.unpack('<8I',remote.read(node,32))
            require(dispatched_fields[3] == fields[3] and dispatched_fields[5:] == fields[5:],
                    'Registered timer payload changed before dispatch')
            owner, stack = current_task(remote), dispatch[13]
            report['dispatched_timer_node'] = hex(node)
            break
        require(remote.command('s').startswith('T05'), 'Unexpected other-timer step')
    else:
        raise ValueError('Registered error timer node was not dispatched')
    call, _ = until_task(remote, 0xfe44a4d8, owner, stack)
    require((call[6],call[0],call[1]) == (fields[6],fields[5],fields[7]), 'Timer callback argument mismatch')
    entered, _ = until_task(remote, 0xfe44656e, owner, stack)
    require(entered[14] == 0xfe44a4db, 'Unexpected error callback caller')
    notify, _ = until_task(remote, 0xfe446588, owner, stack-8)
    payload = struct.unpack('<I',remote.read(notify[1],4))[0]
    require((notify[0],notify[2],payload) == (0x80030002,4,0x20003), 'Unexpected native notification')
    require(notify[3] == struct.unpack('<I',remote.read(0x504c,4))[0], 'Notification target changed')
    report['native_notification'] = {'event':hex(notify[0]), 'bytes':notify[2],
                                      'payload':hex(payload), 'callback':hex(notify[3])}
    report['abort_stop'] = remote.run_until_uart(output/'uart.log',b'ErrorSend (103, ABORT)')
    report['native_abort_observed'] = True
    report['guest_runtime_state_written_by_observer'] = False
    report['limits'] = ('Expected startup failure trace, not successful boot. The registered timer node is '
                        'followed through actual dispatch and notification; the optional property is skipped '
                        'by native code. The empty-package control contains no camera calibration values.')
    return report
