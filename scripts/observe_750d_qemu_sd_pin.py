# SPDX-License-Identifier: GPL-2.0-or-later
"""Observe an owned SD input through original 750D Startup pin reads."""
from observe_750d_qemu_properties import current_task, registers, require, until_task
from observe_750d_qemu_startup_wait import words, task_name

PEER_SHA256 = 'd60613a4aa24eb2835e884519c2aecb0aa803a200da2770db957438b27384681'
PIN = 0xd20b0234


def sample(remote, state, callsite, caller, poll_count):
    remote.until(callsite)
    remote.until(0xfe506a2c)
    entry, owner = registers(remote), current_task(remote)
    require(task_name(remote, owner) == 'Startup' and entry[0] == PIN and
            entry[14] & ~1 == caller and entry[4] == poll_count and entry[6] == 20000,
            'Unexpected original SD pin call')
    task = words(remote, owner, 21)
    require(task[7] <= entry[13] <= task[7]+task[8]-32, 'SD pin reader outside task stack')
    # Observe the guest LDR result rather than issuing a debugger MMIO read.
    loaded, _ = until_task(remote, 0xfe506a2e, owner, entry[13])
    returned, _ = until_task(remote, caller, owner, entry[13])
    require(loaded[0] == (0x10000 if state == 'high' else 0) and
            returned[0] == (1 if state == 'high' else 0), 'Owned SD pin input mismatch')
    return {'call': hex(callsite), 'return': hex(caller), 'load': '0xfe506a2c',
            'address': hex(PIN), 'raw_native_load': hex(loaded[0]), 'selected_bit': 16,
            'native_result': returned[0], 'native_poll_count': poll_count,
            'task': 'Startup', 'task_and_stack_matched': True}, entry, owner


def observe(remote, state, descriptor):
    require(state in ('low', 'high'), 'Unsupported SD pin fixture')
    first, entry, owner = sample(remote, state, 0xfe0cf89e, 0xfe0cf8a2, 0)
    rows = [first]
    if state == 'low':
        for call, caller in ((0xfe0cfa80, 0xfe0cfa84), (0xfe0cfa9a, 0xfe0cfa9e)):
            row, _, _ = sample(remote, state, call, caller, 20000)
            rows.append(row)
        remote.until(0xfe52fa48)
        stopped = registers(remote)
        require(current_task(remote) == owner and stopped[13] == entry[13] and
                stopped[:3] == (0xfe0cfb50, 0xfe0ce74c, 1674), 'Unexpected low SD pin boundary')
        boundary = {'kind': 'original_sd_input_assertion_entry', 'pc': '0xfe52fa48',
                    'source_unit': 'Startup.c', 'line': 1674, 'assertion_body_executed': False}
    else:
        accepted, _ = until_task(remote, 0xfe0cf8b4, owner, entry[13])
        require(accepted[0] == 1 and accepted[4] == 0, 'High SD input did not exit first poll')
        until_task(remote, 0xfe0cfaac, owner, entry[13])
        parent = words(remote, entry[13]+20, 1)[0] & ~1
        require(parent == 0xfe0cef9e, 'Unexpected SD pin function caller')
        returned, _ = until_task(remote, parent, owner, entry[13]+24)
        boundary = {'kind': 'original_sd_input_function_return', 'pc': hex(parent),
                    'function_entry': '0xfe0cf88e', 'native_return_uninterpreted': hex(returned[0]),
                    'first_poll_satisfied': True, 'task_and_stack_matched': True,
                    'startup_callback_completed': False}
    control = words(remote, descriptor, 9)
    obj = words(remote, 0x4be0, 1)[0]
    require(control[7:9] == (3, 0xc0004) and words(remote, obj+184, 2) == (0, 0x20000),
            'Unexpected SD pin Startup/resource state')
    return {'choice': state, 'reads': rows, 'boundary': boundary,
            'dispatcher_next_wait_index': 3, 'pending_mask': '0xc0004',
            'resource_callback_retains_cleared_state': True,
            'guest_mmio_read_by_debugger': False, 'helper_return_forced': False,
            'firmware_patched': False, 'recovered_camera_electrical_state': False,
            'full_boot_proven': False, 'raw_frame_observed': False,
            'limits': 'Explicit owned virtual input. High passes only the native SD input function; '
                      'its containing Startup callback and later dependencies remain unqualified. '
                      'Low reaches the guarded original assertion entry. No real SD electrical '
                      'state, full camera boot, FIO write/readback, sensor or RAW proof.'}
