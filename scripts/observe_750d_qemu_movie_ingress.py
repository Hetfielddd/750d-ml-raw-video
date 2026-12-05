# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded, read-only movie-packet dispatch observer for an owned QEMU peer."""
import hashlib
import struct
from observe_750d_qemu_properties import current_task, registers, require, until_task
from observe_750d_qemu_startup_wait import words, task_name

PEER_SHA256 = 'e5fa6253bd31f78d7638dbdedb6962599811a47bf7297f83790651fec797a586'
INPUT = (0, 0, 2500, 0, 0, 1, 0, 0)
OUTPUT = (0, 0, 2997, 1, 0, 1, 0, 0)
POINTS = (0xfe445262, 0xfe396552, 0xfe39678c, 0xfe396790, 0xfe396574,
          0xfe3967a2, 0xfe3967a4, 0xfe3967b0, 0xfe3967ce, 0xfe52fa48)


class MovieIngress:
    def __init__(self, remote, choice, sd_pin=None):
        require(choice in ('absent', 'zero'), 'Unsupported movie-system control')
        self.remote, self.choice, self.sd_pin = remote, choice, sd_pin
        self.original_command, self.original_until = remote.command, remote.until
        self.events, self.owner, self.frame, self.payload = [], None, None, None
        self.manager = None
        self.expected = None
        self.installed = set()
        remote.command, remote.until = self.command, self.until

    def until(self, address):
        self.expected = address
        for pc in POINTS:
            require(self.command(f'Z0,{pc:x},2') == 'OK', 'Movie breakpoint setup failed')
        return self.original_until(address)

    def command(self, command):
        # The handshake also observes ingress. Share one physical breakpoint;
        # repeated QEMU Z0 requests otherwise accumulate duplicate breakpoints.
        if command.startswith(('Z0,', 'z0,')):
            address = int(command.split(',')[1], 16)
            if address in POINTS:
                adding = command.startswith('Z')
                if (address in self.installed) == adding:
                    return 'OK'
                result = self.original_command(command)
                if result == 'OK':
                    if adding:
                        self.installed.add(address)
                    else:
                        self.installed.remove(address)
                return result
        result = self.original_command(command)
        while command == 'c' and result.startswith('T05'):
            regs = registers(self.remote)
            pc = regs[15]
            if pc not in POINTS:
                break
            require(pc != 0xfe52fa48, 'Stopped before unexpected native assertion')
            self.record(pc, regs)
            if pc == self.expected:
                break
            require(self.command(f'z0,{pc:x},2') == 'OK', 'Movie breakpoint removal failed')
            require(self.original_command('s').startswith('T05'), 'Movie observer step failed')
            require(self.command(f'Z0,{pc:x},2') == 'OK', 'Movie breakpoint rearm failed')
            result = self.original_command('c')
        return result

    def record(self, pc, regs):
        remote = self.remote
        if pc == 0xfe445262:
            if regs[:2] != (1, 0x4e):
                return
            require(not self.events and regs[2] == 32 and
                    0x4000 <= regs[3] <= 0x20000000-32, 'Unexpected movie peer packet')
            require(remote.read(regs[3], 32) == struct.pack('>8I', *INPUT), 'Owned packet mismatch')
            self.payload = regs[3]
            self.events.append({'pc': hex(pc), 'class': 1, 'command': '0x4e', 'bytes': 32,
                                'owned_words_big_endian': list(INPUT), 'camera_capture': False})
            return
        require(self.events and len(self.events) < 16, 'Movie dispatch sequence bound violated')
        owner = current_task(remote)
        require(task_name(remote, owner) == 'PropMgr', 'Movie dispatch left PropMgr')
        if pc == 0xfe396552:
            require(self.owner is None and regs[1:4] == (0x4e, self.payload, 32),
                    'Unexpected original movie dispatch arguments')
            task = words(remote, owner, 21)
            require(task[7] <= regs[13] <= task[7]+task[8]-56, 'Movie dispatch outside task stack')
            self.owner, self.frame, self.manager = owner, regs[13], regs[0]
        else:
            require(owner == self.owner and regs[13] == self.frame-56,
                    'Movie dispatch changed native task/frame')
        event = {'pc': hex(pc), 'task_and_stack_matched': True}
        if pc == 0xfe39678c:
            require(regs[:3] == (0x02040003, regs[13]+32, regs[13]+28),
                    'Unexpected native movie-system getter arguments')
            event['property_id'] = '0x2040003'
        elif pc == 0xfe396790:
            require(regs[4:6] == (self.payload, 0x80000039) and
                    words(remote, self.payload, 8) == INPUT, 'Native endian conversion mismatch')
            require(regs[0] == (1 if self.choice == 'absent' else 0), 'Unexpected system getter result')
            event.update(property_id='0x2040003', native_getter_result=hex(regs[0]),
                         native_payload_words=list(INPUT))
            if self.choice == 'zero':
                length, address = words(remote, regs[13]+28, 2)
                require(length == 4 and 0x4000 <= address <= 0x60000000-4 and
                        struct.unpack('<I', remote.read(address, 4)) == (0,), 'Owned system field not selected')
                event.update(selected_bytes=length, selected_value=0)
            else:
                event['failed_outputs_dereferenced'] = False
        elif pc == 0xfe3967a2:
            require(self.choice == 'zero' and regs[:3] == (self.payload, 0, 0xfe134f65),
                    'Unexpected original movie conversion callback')
            event['native_callback'] = hex(regs[2])
        elif pc == 0xfe3967a4:
            require(self.choice == 'zero' and regs[0] == 1 and
                    words(remote, self.payload, 8) == OUTPUT, 'Unexpected native converted movie input')
            event.update(native_callback_result=1, converted_owned_words=list(OUTPUT))
        elif pc in (0xfe3967b0, 0xfe3967ce):
            require(self.choice == 'zero', 'Missing-field control reached movie publication')
            expected = ((self.manager, 0x80000039, self.payload, 32) if pc == 0xfe3967b0 else
                        (0x80000039, self.payload, 32, regs[3]))
            require(regs[:4] == expected and words(remote, self.payload, 8) == OUTPUT,
                    'Unexpected native movie publication arguments')
            event.update(id='0x80000039', bytes=32)
        self.events.append(event)

    def finish(self, created):
        remote = self.remote
        remote.until(0xfe106e62)
        entry, owner = registers(remote), current_task(remote)
        require(task_name(remote, owner) == 'RscMgr', 'Unexpected movie consumer task')
        event = words(remote, entry[5], 3)
        require(event == (0x80000039, int(created['payload'], 16), 32),
                'Movie event lost original registry identity')
        expected = struct.pack('<8I', *OUTPUT) if self.choice == 'zero' else None
        payload = remote.read(event[1], 32)
        sha = hashlib.sha256(payload).hexdigest()
        require(payload == expected if expected is not None else sha == created['source_sha256'],
                'Unexpected movie event value')
        until_task(remote, 0xfe106e74, owner, entry[13])
        copy = registers(remote)
        require(copy[:3] == (entry[4]+424, event[1], 32), 'Unexpected native resource movie copy')
        until_task(remote, 0xfe106e78, owner, entry[13])
        require(remote.read(entry[4]+424, 32) == payload, 'Resource movie copy mismatch')
        expected_pcs = [0xfe445262, 0xfe396552, 0xfe39678c, 0xfe396790]
        if self.choice == 'zero':
            expected_pcs += [0xfe3967a2, 0xfe3967a4, 0xfe3967b0, 0xfe3967ce]
        expected_pcs += [0xfe396574]
        require([int(e['pc'], 16) for e in self.events] == expected_pcs,
                'Incomplete original movie dispatch chain')
        result = {'movie_system_fixture': self.choice, 'events': self.events,
                'native_consumer': {'entry': '0xfe106e62', 'copy_call': '0xfe106e74',
                                    'stop': '0xfe106e78', 'task': 'RscMgr', 'bytes': 32,
                                    'same_registry_payload': True, 'copied_sha256': sha,
                                    'scalar_word_2': words(remote, entry[4]+432, 1)[0],
                                    'task_and_stack_matched': True},
                'native_movie_value_updated': self.choice == 'zero',
                'host_movie_state_written': False, 'host_firmware_patched': False,
                'raw_frame_observed': False, 'full_boot_proven': False,
                'limits': 'Owned virtual peer and optional zero system property. Stops after native '
                          'RscMgr movie copy, before later startup/resource completion. No FIO '
                          'write/readback, camera boot, sensor, real frame rate or RAW proof.'}
        if self.choice == 'zero':
            result['resource_readiness'] = self.follow_ready()
            result['limits'] = ('Owned peer and zero system property allow native resource-ready '
                                'notification. Stops at the next Startup SD-input assertion entry '
                                'before its body executes. No full boot, FIO write/readback, '
                                'camera settings, sensor frame, real frame rate or RAW proof.')
        if self.sd_pin is not None:
            result['limits'] = result['resource_readiness']['sd_input']['limits']
        return result

    def follow_ready(self):
        remote = self.remote
        # End interception; retain one independent assert guard while following
        # the original notification. No callback or GPIO return is supplied.
        for pc in tuple(self.installed):
            if pc != 0xfe52fa48:
                require(self.command(f'z0,{pc:x},2') == 'OK', 'Movie breakpoint cleanup failed')
        remote.command, remote.until = self.original_command, self.original_until
        descriptor = words(remote, 0x4520, 1)[0]
        for _ in range(64):
            remote.until(0xfe0da032)
            entry, owner = registers(remote), current_task(remote)
            if entry[1] == 0x20000:
                break
            require(remote.command('s').startswith('T05'), 'Other notification did not step')
        else:
            raise ValueError('Native resource-ready notification not observed')
        require(entry[0] == descriptor and task_name(remote, owner) == 'RscMgr',
                'Resource-ready notification has unexpected native owner')
        before = words(remote, descriptor, 9)
        require(before[7] == 2 and before[8] & 0x20000, 'Resource dependency not pending')
        returned, _ = until_task(remote, entry[14] & ~1, owner, entry[13])
        after = words(remote, descriptor, 9)
        require(returned[0] == 0 and after[8] == before[8] & ~0x20000,
                'Native resource notification did not clear its dependency')
        if self.sd_pin is not None:
            from observe_750d_qemu_sd_pin import observe
            return {'notification_entry': '0xfe0da032', 'task': 'RscMgr', 'mask': '0x20000',
                    'pending_before': hex(before[8]), 'pending_after': hex(after[8]),
                    'native_return': hex(returned[0]), 'task_and_stack_matched': True,
                    'resource_callback_cleared_natively': True,
                    'sd_input': observe(remote, self.sd_pin, descriptor)}
        remote.until(0xfe52fa48)
        stopped, startup_owner = registers(remote), current_task(remote)
        require(stopped[:3] == (0xfe0cfb50, 0xfe0ce74c, 1674) and
                task_name(remote, startup_owner) == 'Startup', 'Unexpected later assertion guard')
        later = words(remote, descriptor, 9)
        obj = words(remote, 0x4be0, 1)[0]
        require(later[7:9] == (3, 0xc0004) and
                words(remote, obj+184, 2) == (0, 0x20000),
                'Unexpected later Startup state or retained resource callback')
        return {'notification_entry': '0xfe0da032', 'task': 'RscMgr', 'mask': '0x20000',
                'pending_before': hex(before[8]), 'pending_after': hex(after[8]),
                'native_return': hex(returned[0]), 'task_and_stack_matched': True,
                'resource_callback_cleared_natively': True,
                'next_startup_boundary': {'pc': '0xfe52fa48', 'task': 'Startup',
                    'source_unit': 'Startup.c', 'line': 1674, 'check': 'SD input-pin state',
                    'dispatcher_next_wait_index': later[7], 'pending_mask': hex(later[8]),
                    'assertion_body_executed': False, 'gpio_value_forced': False}}
