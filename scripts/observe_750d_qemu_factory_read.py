# SPDX-License-Identifier: GPL-2.0-or-later
"""Task/frame-qualified native reads of explicitly artificial property packages."""
import hashlib
import struct

from observe_750d_qemu_properties import current_task, registers, require, until_task


def observe(remote, values, populated):
    seen, rows = set(), []
    for _ in range(192):
        remote.until(0xfe446d6a)
        entry = registers(remote)
        if entry[0] in values:
            owner = current_task(remote)
            returned, skipped = until_task(remote, entry[14] & ~1, owner, entry[13])
            row = {'id': hex(entry[0]), 'task': hex(owner), 'caller': hex(entry[14] & ~1),
                   'native_result': hex(returned[0]), 'other_task_hits': skipped,
                   'task_and_stack_matched': True}
            require(returned[0] == (0 if populated else 1), 'Unexpected property lookup result')
            if populated:
                pointer = struct.unpack('<I', remote.read(entry[1], 4))[0]
                size = struct.unpack('<I', remote.read(entry[2], 4))[0]
                require(size == len(values[entry[0]]), 'Unexpected returned property size')
                require(0x40000000 <= pointer < pointer+size <= 0x60000000,
                        'Expected emulated RAM alias')
                actual = remote.read(pointer, size)
                require(actual == values[entry[0]], 'Native property payload differs from fixture')
                row.update(pointer=hex(pointer), bytes=size,
                           sha256=hashlib.sha256(actual).hexdigest(), exact_fixture_match=True)
                if entry[0] in (0x04010000, 0x04010002):
                    # Original callers immediately consume the first word, not the entire blob.
                    stop = 0xfe15c848 if entry[0] == 0x04010000 else 0xfe15c864
                    consumed, other_hits = until_task(remote, stop, owner, entry[13])
                    destination = consumed[4] + (16 if entry[0] == 0x04010000 else 20)
                    require(0 < destination < 0x20000000, 'Consumer store outside main RAM')
                    stored = remote.read(destination, 4)
                    require(stored == actual[:4], 'Original first-word consumer store differs')
                    row['native_consumer'] = {'stop': hex(stop), 'destination': hex(destination),
                                              'bytes': 4, 'first_word_store_matched': True,
                                              'task_and_stack_matched': True, 'other_task_hits': other_hits}
            # Failed getter outputs are undefined: never read them in the empty control.
            rows.append(row)
            seen.add(entry[0])
            if seen == set(values):
                return {'reads': rows, 'all_seven_observed': True,
                        'guest_getter_outputs_written_by_host': False,
                        'limits': 'Stops after seven original getter returns. Owned wrappers and '
                                  'cross-namespace factory values are virtual inputs, not recovered '
                                  'camera calibration or semantic equivalence. No complete boot, '
                                  'GUI, Magic Lantern execution, sensor or RAW frame.'}
        require(remote.command('s').startswith('T05'), 'Expected native single step')
    raise ValueError('Property observation stop bound exceeded')
