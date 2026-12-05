# SPDX-License-Identifier: GPL-2.0-or-later
"""Explicit PC-only namespace remapping, never recovered camera calibration."""
import hashlib
import struct

FACTORY_SHA256 = '5b10b12e4830d567d3df5c771aab60e92f0d79df119661baaba937d9732e8575'
MAPPING = {0x0206000a: 0x0006000a, 0x0206000b: 0x0006000b,
           0x0206000c: 0x0006000c, 0x02060022: 0x00060022,
           0x02060023: 0x00060023, 0x04010000: 0x00010000,
           0x04010002: 0x00010002}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def factory_fields(data):
    require(hashlib.sha256(data).hexdigest() == FACTORY_SHA256,
            'Factory record identity mismatch')
    fields = {}
    offset = 16
    end = 8 + struct.unpack_from('<I', data, 12)[0]
    require(16 <= end <= len(data), 'Invalid factory package bounds')
    while offset + 4 <= end:
        group = struct.unpack_from('<I', data, offset)[0]
        if group == 0xff0000:
            return fields
        require(offset + 8 <= end, 'Truncated factory group')
        size = struct.unpack_from('<I', data, offset+4)[0]
        require(12 <= size <= end-offset, 'Invalid factory group size')
        inner = offset + 8
        terminated = False
        while inner + 4 <= offset + size:
            leaf = struct.unpack_from('<I', data, inner)[0]
            if leaf == 0xffff:
                terminated = True
                break
            require(inner + 8 <= offset + size, 'Truncated factory leaf')
            length = struct.unpack_from('<I', data, inner+4)[0]
            require(8 <= length <= offset+size-inner, 'Invalid factory leaf size')
            ident = group | leaf
            require(ident not in fields, 'Duplicate factory property')
            fields[ident] = (inner+8, data[inner+8:inner+length])
            inner = (inner+length+3) & ~3
        require(terminated, 'Missing factory leaf terminator')
        offset = (offset+size+3) & ~3
    raise ValueError('Missing factory group terminator')


def packet(kind, values):
    """Owned wrapper: groups use bits 16..23, leaves contain FULL property IDs."""
    require(kind in (0x02000000, 0x04000000, 0x0b000000), 'Unsupported fixture namespace')
    groups = {}
    for ident, value in values.items():
        require(ident & 0xff000000 == kind and ident & 0xffff != 0xffff,
                'Property outside namespace or collides with terminator')
        groups.setdefault(ident & 0xff0000, []).append((ident, value))
    body = bytearray()
    for group, entries in sorted(groups.items()):
        payload = bytearray()
        for ident, value in sorted(entries):
            payload.extend(struct.pack('<II', ident, len(value)+8) + value)
            payload.extend(bytes(-len(payload) % 4))
        payload.extend(struct.pack('<I', 0xffff))
        body.extend(struct.pack('<II', group, len(payload)+8) + payload)
    body.extend(struct.pack('<I', 0xff0000))
    package = struct.pack('<II', kind, len(body)+8) + body
    return struct.pack('<II', 0xffff, len(package)+12) + package + struct.pack('<I', 0x1f000000)


def runtime_fields():
    """Owned examples for the reviewed consumer, not Canon camera defaults."""
    return {0x02000002: struct.pack('<I', 3), 0x02050019: bytes(8),
            0x0205001a: bytes(4), 0x02050036: bytes(4)}


def build(factory, populated, runtime=False, file_number=False, storage=False, movie_system=False):
    require(not runtime or populated, 'Runtime fixture requires populated virtual packages')
    require(not file_number or runtime, 'File numbering fixture requires runtime values')
    require(not storage or file_number, 'Storage fixture requires numbering fixture')
    require(not movie_system or storage, 'Movie-system fixture requires storage fixture')
    fields = factory_fields(factory)
    values = {target: fields[source][1] for target, source in MAPPING.items()}
    if runtime:
        values.update(runtime_fields())
    if file_number:
        values[0x02040008] = bytes(4)
    storage_ids = (0x02010007, 0x02010001, 0x02010011, 0x02010016, 0x0201000a, 0x02010004)
    if storage:
        values.update({ident: bytes(4) for ident in storage_ids})
    if movie_system:
        values[0x02040003] = bytes(4)
    packets = [(address, packet(kind, {key: value for key, value in values.items()
                                      if populated and key & 0xff000000 == kind}))
               for address, kind in ((0xfd100000, 0x02000000),
                                     (0xfd180000, 0x04000000),
                                     (0xfd2e0000, 0x0b000000))]
    metadata = {'choice': 'runtime-neutral' if runtime else 'factory-remap' if populated else 'empty',
                'recovered_camera_calibration': False,
                'namespace_equivalence_proven': False,
                'factory_record_sha256': FACTORY_SHA256,
                'packets': [{'address': hex(address), 'bytes': len(data),
                             'sha256': hashlib.sha256(data).hexdigest()}
                            for address, data in packets],
                'remapped_fields': [{'target_id': hex(target), 'source_id': hex(source),
                                     'source_record_offset': hex(fields[source][0]),
                                     'bytes': len(fields[source][1]),
                                     'sha256': hashlib.sha256(fields[source][1]).hexdigest()}
                                    for target, source in sorted(MAPPING.items())] if populated else []}
    if runtime:
        metadata['owned_runtime_fields'] = [{'id': hex(ident), 'bytes': len(value),
                                             'hex': value.hex(), 'camera_default_proven': False}
                                            for ident, value in sorted(runtime_fields().items())]
    metadata['file_number_fixture'] = {'choice': 'zero' if file_number else 'absent',
                                       'id': '0x2040008', 'bytes': 4,
                                       'hex': '00000000' if file_number else None,
                                       'camera_default_proven': False}
    metadata['storage_fixture'] = {'choice': 'zero' if storage else 'absent',
                                   'owned_fields': [{'id': hex(ident), 'bytes': 4, 'hex': '00000000'}
                                                    for ident in storage_ids] if storage else [],
                                   'camera_defaults_proven': False}
    if movie_system:
        metadata['movie_system_fixture'] = {'id': '0x2040003', 'bytes': 4,
                                             'hex': '00000000', 'camera_default_proven': False}
    return packets, values, metadata
