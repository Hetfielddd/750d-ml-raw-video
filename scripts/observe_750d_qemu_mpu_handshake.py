# SPDX-License-Identifier: GPL-2.0-or-later
"""Native request/reply/ready chain under a declared initial MPU line fixture."""
import hashlib
import struct

from observe_750d_qemu_properties import current_task, registers, require, until_task
from observe_750d_qemu_startup_wait import words, task_name


def observe(remote, seeded, runtime_values=None, phase_hook=None):
    remote.until(0xfe17d74a)
    entry, owner = registers(remote), current_task(remote)
    require(task_name(remote, owner) == 'Startup' and entry[1] == 4 and
            entry[14] & ~1 == 0xfe5480aa, 'Unexpected initial native transport request')
    require(remote.read(entry[0], 4) == bytes.fromhex('04020000'), 'Unexpected native init packet')
    queued, skipped = until_task(remote, 0xfe17d7a4, owner, entry[13]-24)
    require(queued[:2] == (0xd20b0884, 0xc0003), 'Unexpected native request MMIO')
    buffer = queued[4]
    require(0x4000 <= buffer < 0x20000000-16 and remote.read(buffer+2, 1) == b'\x01',
            'Native packet buffer not marked pending')
    report = {'initial_line_high_fixture': seeded, 'native_packet_header_hex': '04020000',
              'request': {'task': hex(owner), 'task_name': 'Startup', 'buffer': hex(buffer),
                          'request_register': hex(queued[0]), 'value': hex(queued[1]),
                          'task_and_stack_matched': True, 'other_task_hits': skipped},
              'host_ready_message_injected': False, 'host_ready_flag_written': False,
              'host_firmware_instructions_patched': False,
              'peer_reply_source': 'Unmodified QEMU generic MPU spell set derived from 60D',
              'peer_reply_is_750d_camera_capture': False}
    # Execute the actual original STR; this is not a debugger MMIO write.
    require(remote.command('s').startswith('T05'), 'Native request store did not step')
    if not seeded:
        returned, skipped = until_task(remote, entry[14] & ~1, owner, entry[13])
        require(returned[0] == 0, 'Native queue function failed')
        try:
            remote.until(0xfe445262)
        except RuntimeError as error:
            require(str(error).startswith('Timeout before fe445262:'), 'Unexpected cold-line failure')
            require(remote.command('z0,fe445262,2') == 'OK', 'Cold-line breakpoint removal failed')
        else:
            raise ValueError('Cold-line control unexpectedly received a property event')
        descriptor = words(remote, 0x451c+4, 1)[0]
        control = words(remote, descriptor, 9)
        require(control[7:9] == (1, 2) and words(remote, 0x500c, 1)[0] == 0,
                'Expected cold-line readiness wait')
        require(remote.read(buffer+2, 1) == b'\x01', 'Cold-line request unexpectedly drained')
        report.update(native_queue_result=hex(returned[0]), property_event_observed=False,
                      pending_mask=hex(control[8]), property_ready_flag=0,
                      original_request_still_pending=True)
    else:
        remote.until(0xfe445262)
        ingress, bookkeeping_task = registers(remote), current_task(remote)
        require(ingress[:3] == (2, 0, 39) and ingress[14] & ~1 == 0xfe548030 and
                words(remote, 0x4fa8, 1)[0] == 0xfe445263,
                'Unexpected original receive-parser event')
        require(0x4000 <= ingress[3] < 0x20000000-39, 'Received payload outside RAM')
        payload_hash = hashlib.sha256(remote.read(ingress[3], 39)).hexdigest()
        require(words(remote, 0x500c, 1)[0] == 0, 'Ready flag already set before native callback')
        callback, skipped = until_task(remote, 0xfe44529c, bookkeeping_task, ingress[13]-32)
        require(callback[0] == 2 and callback[3] == 0xfe0ce2d9,
                'Unexpected registered readiness callback dispatch')
        signal, more = until_task(remote, 0xfe0da032, bookkeeping_task, ingress[13]-32)
        require(signal[1] == 2 and signal[14] & ~1 == 0xfe44529e,
                'Readiness callback did not reach original startup signal')
        descriptor = signal[0]
        before = words(remote, descriptor, 9)
        require(before[7:9] == (1, 2), 'Unexpected startup state before readiness signal')
        returned, extra = until_task(remote, 0xfe44529e, bookkeeping_task, signal[13])
        require(returned[0] == 0 and words(remote, descriptor, 9)[7:9] == (1, 0),
                'Original startup dependency was not cleared')
        until_task(remote, 0xfe4452a2, bookkeeping_task, ingress[13]-32)
        require(words(remote, 0x500c, 1)[0] == 1 and
                words(remote, descriptor, 9)[7:9] == (1, 0), 'Native ready state not published')
        report.update(property_event_observed=True,
                      receive_event={'class': 2, 'id': 0, 'bytes': 39, 'sha256': payload_hash,
                                     'parser_return': '0xfe548030',
                                     'task_pointer_during_interrupt': hex(bookkeeping_task)},
                      ready_callback='0xfe0ce2d9', startup_descriptor=hex(descriptor),
                      startup_signal_result=hex(returned[0]), pending_mask='0x0',
                      property_ready_flag=1, callback_stack_and_context_matched=True,
                      other_context_hits=skipped+more+extra,
                      stop='Original ingress after ready flag store, before further property processing')
        for _ in range(192):
            remote.until(0xfe446d6a)
            lookup, lookup_owner = registers(remote), current_task(remote)
            if lookup[0] == 0x02000002 and lookup[14] & ~1 == 0xfe15b276:
                failed, other = until_task(remote, 0xfe15b276, lookup_owner, lookup[13])
                require(failed[0] == (0 if runtime_values is not None else 1) and
                        task_name(remote, lookup_owner) == 'PropMgr',
                        'Unexpected next property-consumer boundary')
                if runtime_values is not None:
                    from observe_750d_qemu_picture_runtime import observe as observe_runtime
                    return observe_runtime(remote, lookup, failed, report, runtime_values, phase_hook=phase_hook)
                # Failed output pointer/length are undefined. Never dereference them.
                report['next_missing_property'] = {'id': hex(lookup[0]), 'native_result': hex(failed[0]),
                                                   'caller': '0xfe15b276', 'task': hex(lookup_owner),
                                                   'task_name': 'PropMgr', 'task_and_stack_matched': True,
                                                   'other_task_hits': other,
                                                   'failed_output_pointer_read_by_host': False}
                report['stop'] = 'Failed native getter return, before original unchecked pointer dereference'
                break
            require(remote.command('s').startswith('T05'), 'Unexpected property lookup step')
        else:
            raise ValueError('Next missing-property observation bound exceeded')
    report['limits'] = ('Initial peripheral line state is an explicit virtual input, not recovered '
                        'camera reset state. Baseline QEMU generic MPU replies are based on another '
                        'model. Qualifies native readiness publication and stops at the next '
                        'failed property consumer (or bounded absent-line wait), '
                        'not next-phase execution, complete boot, GUI, sensor or RAW recording.')
    return report
