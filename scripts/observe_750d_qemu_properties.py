# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only native property-source observations for the pinned QEMU experiment.

Breakpoints are qualified by Canon's current task pointer and native stack frame.
No property registration, helper return, package or guest instruction is supplied.
"""
import struct


def require(condition, message):
    if not condition:
        raise ValueError(message)


def registers(remote):
    packet = bytes.fromhex(remote.command('g'))
    require(len(packet) == 168, 'Unexpected legacy ARM register packet')
    return struct.unpack_from('<16I', packet)


def current_task(remote):
    task = struct.unpack('<I', remote.read(0x44f4, 4))[0]
    require(0x4000 <= task < 0x20000000 and task % 4 == 0, 'Unexpected native current task')
    return task


def until_task(remote, address, task, sp):
    skipped = 0
    for _ in range(64):
        remote.until(address)
        regs = registers(remote)
        if current_task(remote) == task and regs[13] == sp:
            return regs, skipped
        skipped += 1
        require(remote.command('s').startswith('T05'), 'Unexpected other-task step')
    raise ValueError('Other-task observation bound reached')


def direct_scan(remote, task, entry, descriptor):
    addresses = (0xfe446268, entry[14] & ~1)
    observations, skipped = [], 0
    for _ in range(256):
        for address in addresses:
            require(remote.command(f'Z0,{address:x},2') == 'OK', 'Property breakpoint setup failed')
        try:
            stop = remote.command('c')
        except TimeoutError:
            remote.sock.sendall(b'\x03')
            remote.receive()
            raise ValueError('Native direct scan did not reach a bounded stop')
        regs = registers(remote)
        for address in addresses:
            require(remote.command(f'z0,{address:x},2') == 'OK', 'Property breakpoint removal failed')
        require(stop.startswith('T05'), 'Unexpected property stop')
        if current_task(remote) == task:
            if regs[15] == addresses[1] and regs[13] == entry[13]:
                return observations, regs, skipped
            # Original prologue pushes 36 bytes and reserves 52 bytes.
            if regs[15] == addresses[0] and regs[13] == entry[13]-88:
                address, word = regs[5], regs[0]
                base, span, stride = descriptor[0], descriptor[2]*descriptor[3], descriptor[8]
                require(base <= address < base+span and stride > 0 and (address-base) % stride == 0,
                        'Native candidate outside descriptor window')
                require(struct.unpack('<I', remote.read(address, 4))[0] == word,
                        'Native loaded header does not match source memory')
                require(not observations or address != int(observations[-1]['source'], 16),
                        'Duplicate header stop without native progress')
                observations.append({'source': hex(address), 'loaded_word': hex(word)})
            else:
                skipped += 1
        else:
            skipped += 1
        # Execute the actual stopped instruction before rearming either address.
        require(remote.command('s').startswith('T05'), 'Unexpected native scan step')
    raise ValueError('Native candidate scan observation bound reached')


def observe(remote):
    observations = []
    for index in range(12):
        remote.until(0xfe446108)
        entry, task = registers(remote), current_task(remote)
        require(0x4000 <= entry[0] <= 0x20000000-56, 'Invalid native descriptor pointer')
        descriptor = struct.unpack('<14I', remote.read(entry[0], 56))
        item = {
            'index': index, 'task': hex(task), 'descriptor': hex(entry[0]),
            'source_base': hex(descriptor[0]), 'window_unit_bytes': descriptor[2],
            'window_units': descriptor[3], 'candidate_stride': descriptor[8],
            'first_registered_type': hex(descriptor[13]),
            'search_start': hex(entry[1]), 'selector': hex(entry[2]),
            'caller_return': hex(entry[14] & ~1), 'entry_sp': hex(entry[13]),
        }
        if descriptor[0] >= 0xfc000000:
            item['direct_header_reads'], after, skipped = direct_scan(remote, task, entry, descriptor)
            item['other_task_or_frame_hits'] = skipped
        else:
            require(descriptor[0] < 0x800000, 'Unexpected serial-flash source window')
            rd, skipped = until_task(remote, 0xfe32ae3c, task, entry[13]-88)
            require(rd[2] == 36, 'Expected the original 36-byte candidate header read')
            require(0x4000 <= rd[1] < 0x20000000-36, 'Invalid header destination')
            item['serial_read'] = {'source_offset': hex(rd[0]), 'bytes': rd[2], 'other_task_hits': skipped}
            returned, skipped = until_task(remote, rd[14] & ~1, task, rd[13])
            require(returned[0] == 0, 'Native serial-header transport failed')
            item['serial_read']['result'] = hex(returned[0])
            item['serial_read']['all_zero'] = not any(remote.read(rd[1], 36))
            item['serial_read']['return_other_task_hits'] = skipped
            after, skipped = until_task(remote, entry[14] & ~1, task, entry[13])
            item['other_task_or_frame_hits'] = skipped
        require(current_task(remote) == task and after[13] == entry[13], 'Getter return changed task/frame')
        item['native_result'] = hex(after[0])
        item['task_and_stack_matched'] = True
        observations.append(item)
        found = {
            'ring_gap': any(x['first_registered_type'] == '0x2000000' and x['native_result'] == '0x7' for x in observations),
            'factory_record': any(x['source_base'] == '0xfdcc0000' and x['native_result'] == '0xfdcc0000' for x in observations),
            'serial_zero_header': any(x.get('serial_read', {}).get('all_zero') and x['native_result'] == '0x7' for x in observations),
            'serial_zero_selector': any(x.get('serial_read', {}).get('all_zero') and x['selector'] == '0x0' and x['native_result'] == '0x20000' for x in observations),
            'rasen_gap': any(x['first_registered_type'] == '0x4000000' and x['native_result'] == '0x7' for x in observations),
        }
        if all(found.values()):
            return {'observations': observations, 'required_cases': found,
                    'guest_property_state_written_by_host': False,
                    'limits': 'Original native startup selections under synthetic assets. Task/frame-qualified '
                              'reads and returns only; no real SF/calibration data or sensor proof.'}
    raise ValueError('Required native property-source cases not all observed')
