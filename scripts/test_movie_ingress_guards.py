# SPDX-License-Identifier: GPL-2.0-or-later
import struct
import unittest
from unittest.mock import patch
from fixture_750d_properties import build
from observe_750d_qemu_movie_ingress import MovieIngress, INPUT


class Remote:
    def __init__(self):
        self.reads = []
        self.commands = []
    def command(self, command):
        self.commands.append(command)
        return 'OK'
    def until(self, address):
        pass
    def read(self, address, count):
        self.reads.append((address, count))
        if (address, count) == (0x9000, 32):
            return struct.pack('<8I', *INPUT)
        raise AssertionError('Unexpected read, including undefined getter output')


class MovieIngressGuards(unittest.TestCase):
    def test_shared_breakpoint_is_not_installed_twice(self):
        remote = Remote()
        observer = MovieIngress(remote, 'absent')
        for command in ('Z0,fe445262,2', 'Z0,fe445262,2', 'z0,fe445262,2'):
            self.assertEqual(observer.command(command), 'OK')
        self.assertEqual(remote.commands, ['Z0,fe445262,2', 'z0,fe445262,2'])
        self.assertFalse(observer.installed)

    def test_movie_system_requires_storage_before_factory_read(self):
        with self.assertRaisesRegex(ValueError, 'requires storage'):
            build(b'', True, runtime=True, movie_system=True)

    def test_rejects_wrong_wire_byte_order(self):
        remote = Remote()
        observer = MovieIngress(remote, 'absent')
        regs = [1, 0x4e, 32, 0x9000] + [0]*12
        with self.assertRaisesRegex(ValueError, 'Owned packet mismatch'):
            observer.record(0xfe445262, tuple(regs))

    def test_missing_system_field_does_not_read_failed_outputs(self):
        remote = Remote()
        observer = MovieIngress(remote, 'absent')
        observer.events = [{'pc': '0xfe445262'}]
        observer.payload, observer.owner, observer.frame = 0x9000, 0x5000, 0xa000
        regs = [0]*16
        regs[0], regs[4], regs[5], regs[13] = 1, 0x9000, 0x80000039, 0xa000-56
        with patch('observe_750d_qemu_movie_ingress.current_task', return_value=0x5000), \
             patch('observe_750d_qemu_movie_ingress.task_name', return_value='PropMgr'):
            observer.record(0xfe396790, tuple(regs))
        self.assertEqual(remote.reads, [(0x9000, 32)])
        self.assertFalse(observer.events[-1]['failed_outputs_dereferenced'])


if __name__ == '__main__':
    unittest.main()
