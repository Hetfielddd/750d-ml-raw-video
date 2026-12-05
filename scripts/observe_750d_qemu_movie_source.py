# SPDX-License-Identifier: GPL-2.0-or-later
"""Qualify the original default-value copy and its later video-mode consumer."""
import hashlib
import struct
from observe_750d_qemu_properties import registers, current_task, require, until_task
from observe_750d_qemu_startup_wait import words, task_name


def creation(remote):
    for _ in range(256):
        remote.until(0xfe395d1c)
        entry = registers(remote)
        if entry[1:3] == (0xfea28518, 32):
            break
        require(remote.command('s').startswith('T05'), 'Other default copy did not step')
    else:
        raise ValueError('Video-mode default creation not found within copy bound')
    owner = current_task(remote)
    task = words(remote, owner, 21)
    require(task_name(remote, owner) == 'Startup' and
            task[7] <= entry[13] <= task[7]+task[8]-32,
            'Unexpected default-copy task or frame')
    descriptor = struct.unpack('<4I', remote.read(0xfea2850c, 16))
    require(descriptor == (1, 0x4e, 0x80000039, 0), 'Unexpected original MPU descriptor')
    source = remote.read(entry[1], 32)
    require(struct.unpack_from('<I', source, 8)[0] == 0x51 and
            struct.unpack_from('<I', source, 12)[0] == 0x8000003b,
            'Unsupported scalar no longer belongs to the adjacent descriptor')
    until_task(remote, 0xfe395d20, owner, entry[13])
    require(remote.read(entry[0], 32) == source, 'Original default copy differs from ROM source')
    published, _ = until_task(remote, 0xfe395d7c, owner, entry[13]+16)
    registry = published[4]
    require(words(remote, registry, 3) == (0x80000039, entry[0], 32),
            'Original property registry did not publish the copied video value')
    return {'id': '0x80000039', 'mpu_descriptor': '0xfea2850c',
            'default_source': '0xfea28518', 'bytes': 32,
            'source_sha256': hashlib.sha256(source).hexdigest(),
            'unsupported_scalar_offset': 8, 'unsupported_scalar': '0x51',
            'next_descriptor_id_at_offset_12': '0x8000003b',
            'native_copy_call': '0xfe395d1c', 'native_copy_return': '0xfe395d20',
            'registry_publication': '0xfe395d7a', 'registry': hex(registry),
            'payload': hex(entry[0]), 'task': hex(owner), 'task_name': 'Startup',
            'task_and_stack_matched': True, 'host_property_or_payload_written': False}


def consumer(remote, created):
    remote.until(0xfe106e62)
    entry, owner = registers(remote), current_task(remote)
    require(task_name(remote, owner) == 'RscMgr', 'Unexpected movie property consumer task')
    event = words(remote, entry[5], 4)
    require(event[:3] == (0x80000039, int(created['payload'], 16), 32),
            'Movie consumer did not receive the original registry payload')
    task = words(remote, owner, 21)
    require(task[7] <= entry[13] <= task[7]+task[8]-32,
            'Movie consumer outside its native stack')
    until_task(remote, 0xfe106e74, owner, entry[13])
    copy = registers(remote)
    require(copy[:3] == (entry[4]+424, event[1], 32), 'Unexpected original movie consumer copy')
    until_task(remote, 0xfe106e78, owner, entry[13])
    copied = remote.read(copy[0], 32)
    require(hashlib.sha256(copied).hexdigest() == created['source_sha256'] and
            words(remote, entry[4]+432, 1)[0] == 0x51,
            'Resource movie input differs from its original default source')
    return {'id': '0x80000039', 'native_event_entry': '0xfe106e62', 'bytes': 32,
            'same_registry_payload': True, 'resource_object': hex(entry[4]),
            'native_copy_call': '0xfe106e74', 'native_copy_return': '0xfe106e78',
            'resource_scalar_offset': 432, 'stored_scalar': '0x51',
            'source_sha256_matched': True, 'task': hex(owner), 'task_name': 'RscMgr',
            'task_and_stack_matched': True, 'host_resource_state_written': False}
