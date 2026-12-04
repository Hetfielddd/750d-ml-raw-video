# SPDX-License-Identifier: GPL-2.0-or-later
"""Qualify the original 750D serial-reader data path with a non-package pattern."""
from observe_750d_qemu_properties import current_task, registers, require, until_task


def pattern():
    return bytes((index*37+0xa3) & 255 for index in range(64))


def observe(remote, alignment):
    remote.until(0xfe32ae3c)
    entry, owner = registers(remote), current_task(remote)
    require(entry[0] == 0x20000 and entry[2] == 36, 'Unexpected initial native serial read')
    returned, skipped = until_task(remote, entry[14] & ~1, owner, entry[13])
    require(returned[0] == 0, 'Native serial read failed')
    actual = remote.read(entry[1], entry[2])
    expected = pattern()[:entry[2]]
    matches = actual == expected
    require(matches == alignment, 'Serial alignment result does not match the requested control')
    # Pattern data is owned test input, not proprietary firmware or settings.
    return {'task': hex(owner), 'source_offset': hex(entry[0]), 'bytes': entry[2],
            'native_result': hex(returned[0]), 'task_and_stack_matched': True,
            'other_task_hits': skipped, 'alignment_enabled': alignment,
            'exact_data_match': matches, 'expected_pattern_hex': expected.hex(),
            'actual_pattern_hex': actual.hex(), 'guest_destination_written_by_host': False,
            'limits': 'Stops on real serial-reader return before property parsing. Pattern is deliberately '
                      'not a valid property package. Qualifies an opt-in receive-framing experiment, '
                      'not physical serial-flash protocol/timing, camera settings or RAW.'}
