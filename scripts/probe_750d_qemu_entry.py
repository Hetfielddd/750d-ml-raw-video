# SPDX-License-Identifier: GPL-2.0-or-later
"""Linux-only bounded QEMU application-entry experiment, NOT a camera boot.

Explicit synthetic assets: FF ROM holes, zero serial flash and CF, poisoned RAM.
Non-reset modes execute an identity-checked synthetic MPU prelude. Startup modes
compare a gapped map with full background coverage. No camera firmware instruction
is patched. Outputs must be new and outside this repository.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import socket
import struct
import subprocess
import time

from audit_750d_qemu_inputs import audit
from decrypt_750d_fir import parse_records

FIXTURE_SHA256 = 'f028a622b677f5e4ed50b6b48cabe8d2bada6c15b5e439ac9a110d4b7504dba1'
STARTUP_FIXTURE_SHA256 = 'b3ce5d984b6a548e8d6ba53327c838931c474a2c595319e3148cbc8f200e211f'
MPU_LINE_FIXTURE_SHA256 = '5eaa1b67e622f85a2e765cd3f2f2bceeb5fe6e99f26b19d6a7dc7121cd7e4856'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Remote:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(2)
        for _ in range(100):
            try:
                self.sock.connect(str(path))
                return
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(.02)
        self.sock.close()
        raise RuntimeError('GDB socket did not start')

    def receive(self):
        while True:
            char = self.sock.recv(1)
            if not char:
                raise RuntimeError('GDB connection closed')
            if char == b'$':
                break
        payload = bytearray()
        while True:
            char = self.sock.recv(1)
            if not char:
                raise RuntimeError('GDB connection closed')
            if char == b'#':
                break
            payload.extend(char)
        checksum = self.sock.recv(1) + self.sock.recv(1)
        require(int(checksum, 16) == sum(payload) & 255, 'GDB checksum mismatch')
        self.sock.sendall(b'+')
        return payload.decode('ascii')

    def command(self, command):
        data = command.encode('ascii')
        self.sock.sendall(b'$' + data + b'#' + f'{sum(data)&255:02x}'.encode('ascii'))
        return self.receive()

    def registers(self):
        packet = bytes.fromhex(self.command('g'))
        require(len(packet) == 168, 'Expected QEMU legacy ARM register packet')
        return {'r0': hex(struct.unpack_from('<I', packet, 0)[0]),
                'r1': hex(struct.unpack_from('<I', packet, 4)[0]),
                'pc': hex(struct.unpack_from('<I', packet, 60)[0]),
                'sp': hex(struct.unpack_from('<I', packet, 52)[0]),
                'lr': hex(struct.unpack_from('<I', packet, 56)[0]),
                'cpsr': hex(struct.unpack_from('<I', packet, 164)[0])}

    def set_pc(self, address):
        packet = bytearray.fromhex(self.command('g'))
        require(len(packet) == 168, 'Unexpected register layout')
        struct.pack_into('<I', packet, 60, address)
        require(self.command('G' + packet.hex()) == 'OK', 'Register write failed')

    def read(self, address, size):
        data = bytearray()
        for offset in range(0, size, 1024):
            count = min(1024, size - offset)
            part = bytes.fromhex(self.command(f'm{address+offset:x},{count:x}'))
            require(len(part) == count, 'Short memory read')
            data.extend(part)
        return bytes(data)

    def write(self, address, data):
        for offset in range(0, len(data), 1024):
            chunk = data[offset:offset+1024]
            require(self.command(f'M{address+offset:x},{len(chunk):x}:' + chunk.hex()) == 'OK',
                    'Memory write failed')

    def until(self, address):
        require(self.command(f'Z0,{address:x},2') == 'OK', 'Breakpoint setup failed')
        try:
            stop = self.command('c')
        except TimeoutError:
            self.sock.sendall(b'\x03')
            self.receive()
            self.last_timeout_registers = self.registers()
            raise RuntimeError(f'Timeout before {address:x}: {self.last_timeout_registers}')
        regs = self.registers()
        require(stop.startswith('T05') and int(regs['pc'], 16) == address,
                f'Unexpected stop: {stop} {regs}')
        require(self.command(f'z0,{address:x},2') == 'OK', 'Breakpoint removal failed')
        return regs

    def run_until_uart(self, path, marker, seconds=2):
        self.sock.sendall(b'$c#63')
        # 'c' has no response until a stop; the socket retains the command ACK.
        end = time.monotonic() + seconds
        observed = False
        while time.monotonic() < end:
            if path.is_file() and marker in path.read_bytes():
                observed = True
                break
            time.sleep(.01)
        self.sock.sendall(b'\x03')
        stop = self.receive()
        require(stop.startswith('T02'), 'Expected explicit debugger interrupt')
        require(observed, 'UART marker not observed within wall-time bound')
        return self.registers()


def native_memory_map(remote, application):
    """Read the original function's linked output; never construct its nodes."""
    global_base, table = struct.unpack_from('<2I', application, 0xfe1758e8-0xfe0a0000)
    node = struct.unpack('<I', remote.read(global_base+4, 4))[0]
    result, seen = [], set()
    while node:
        require(table <= node < table+24*20 and (node-table) % 20 == 0,
                'Native memory-map node outside its table')
        require(node not in seen and len(seen) < 24, 'Native memory-map cycle')
        seen.add(node)
        following, previous, start, end, flags = struct.unpack('<5I', remote.read(node, 20))
        require(start <= end, 'Invalid native memory-map interval')
        require(start == (int(result[-1]['end_inclusive'], 16)+1 if result else 0),
                'Native memory-map output has a gap or overlap')
        result.append({'start':hex(start),'end_inclusive':hex(end),'classification':hex(flags)})
        node = following
    require(result and result[-1]['end_inclusive'] == '0xffffffff', 'Native map does not cover address space')
    return result


def child_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8*1024*1024, 8*1024*1024))


def run(args):
    data = args.records.read_bytes()
    coverage = audit(data)  # exact size/SHA plus internal container checks
    main = next(r for r in parse_records(data) if r['number'] == 6)
    start = int(main['payload_offset'], 16)
    application = data[start:start+main['bytes']]
    fixture = args.mpu_fixture.read_bytes() if args.mpu_fixture else None
    require((args.mode != 'reset') == (fixture is not None), 'mpu/startup modes require --mpu-fixture; reset forbids it')
    if fixture is not None:
        expected = STARTUP_FIXTURE_SHA256 if args.mode in ('startup', 'properties', 'serial-read', 'error-chain', 'factory-read', 'startup-wait', 'mpu-handshake', 'picture-runtime', 'file-manager') else FIXTURE_SHA256
        require(digest(fixture) == expected, 'MPU fixture identity mismatch')
    alignment = getattr(args, 'sio_alignment', None)
    require(alignment in (None, 'off', 'on'), 'Unsupported SIO alignment choice')
    require((args.mode == 'serial-read') == (alignment is not None),
            'serial-read requires --sio-alignment; other modes forbid it')
    ring_fixture = getattr(args, 'ring_fixture', None)
    require(ring_fixture in (None, 'absent', 'empty'), 'Unsupported RING fixture choice')
    require((args.mode == 'error-chain') == (ring_fixture is not None),
            'error-chain requires --ring-fixture; other modes forbid it')
    property_fixture = getattr(args, 'property_fixture', None)
    require(property_fixture in (None, 'empty', 'factory-remap', 'runtime-neutral'), 'Unsupported property fixture choice')
    require((args.mode in ('factory-read', 'startup-wait', 'mpu-handshake', 'picture-runtime', 'file-manager')) == (property_fixture is not None),
            'Property experiment requires --property-fixture; other modes forbid it')
    require((args.mode in ('picture-runtime', 'file-manager')) == (property_fixture == 'runtime-neutral'),
            'Runtime consumer experiment requires runtime-neutral; other modes forbid it')
    require(args.mode != 'mpu-handshake' or property_fixture == 'factory-remap',
            'mpu-handshake requires factory-remap property fixture')
    line_choice = getattr(args, 'mpu_line_fixture', None)
    require(line_choice in (None, 'absent', 'high'), 'Unsupported MPU line fixture choice')
    require((args.mode in ('mpu-handshake', 'picture-runtime', 'file-manager')) == (line_choice is not None),
            'Handshake experiment requires --mpu-line-fixture; other modes forbid it')
    require(args.mode not in ('picture-runtime', 'file-manager') or line_choice == 'high',
            'Runtime consumer experiment requires high MPU line fixture')
    line_path = getattr(args, 'mpu_line_prelude', None)
    require((line_choice == 'high') == (line_path is not None),
            'Only high MPU line fixture requires --mpu-line-prelude')
    line_prelude = line_path.read_bytes() if line_path else None
    if line_prelude is not None:
        require(digest(line_prelude) == MPU_LINE_FIXTURE_SHA256, 'MPU line prelude identity mismatch')
    sd_choice = getattr(args, 'sd_fixture', None)
    require(sd_choice in (None, 'absent', 'blank', 'fat16'), 'Unsupported SD fixture choice')
    require((args.mode == 'file-manager') == (sd_choice is not None),
            'file-manager requires --sd-fixture; other modes forbid it')
    number_choice = getattr(args, 'file_number_fixture', None)
    require(number_choice in (None, 'absent', 'zero'), 'Unsupported file numbering fixture choice')
    require(number_choice is None or args.mode == 'file-manager',
            'File numbering fixture is only supported in file-manager mode')
    storage_choice = getattr(args, 'storage_fixture', None)
    require(storage_choice in (None, 'absent', 'zero'), 'Unsupported storage fixture choice')
    require(storage_choice is None or (args.mode == 'file-manager' and
            number_choice == 'zero' and sd_choice == 'fat16'),
            'Storage observation requires file-manager, zero numbering and FAT16 SD')
    movie_source = getattr(args, 'movie_source', False)
    require(not movie_source or storage_choice == 'zero',
            'Movie source observation requires the zero storage observation')
    movie_ingress = getattr(args, 'movie_ingress', None)
    require(movie_ingress in (None, 'absent', 'zero'), 'Unsupported movie ingress control')
    require(movie_ingress is None or (storage_choice == 'zero' and not movie_source),
            'Movie ingress requires zero storage and forbids movie-source')
    sd_pin = getattr(args, 'sd_pin_fixture', None)
    require(sd_pin in (None, 'low', 'high'), 'Unsupported SD pin fixture')
    require(sd_pin is None or movie_ingress == 'zero', 'SD pin fixture requires zero movie ingress')
    if movie_ingress is not None:
        from observe_750d_qemu_movie_ingress import PEER_SHA256
        if sd_pin is not None:
            from observe_750d_qemu_sd_pin import PEER_SHA256
        require(digest(args.qemu.read_bytes()) == PEER_SHA256, 'Movie peer binary identity mismatch')
    output = args.output.resolve()
    require(not output.exists(), 'Output must be new')
    require(not output.is_relative_to(Path(__file__).resolve().parents[1]),
            'Output must be outside this repository')
    require(len(str(output / 'gdb.sock').encode()) < 100, 'Use a short Linux output path')
    binary = args.qemu.resolve()
    version = subprocess.run([str(binary), '--version'], check=True, timeout=5,
                             capture_output=True, text=True).stdout.splitlines()[0]
    output.mkdir(parents=True)
    (output / '750D').mkdir()
    rom = bytearray(b'\xff' * 0x2000000)
    for record in coverage['mapped_records']:
        r = next(r for r in parse_records(data) if r['number'] == record['number'])
        offset, location = int(r['payload_offset'], 16), int(r['destination'], 16)-0xfc000000
        rom[location:location+r['bytes']] = data[offset:offset+r['bytes']]
    ring_packet = None
    if args.mode == 'error-chain' and ring_fixture == 'empty':
        ring_packet = struct.pack('<6I',0xffff,24,0x02000000,12,0x00ff0000,0x1f000000)
        offset = 0xfd100000-0xfc000000
        require(any(int(hole['start'],16) <= 0xfd100000 and
                    0xfd100000+len(ring_packet) <= int(hole['end_exclusive'],16)
                    for hole in coverage['holes']), 'Ring fixture must stay inside an unrepresented ROM gap')
        require(rom[offset:offset+len(ring_packet)] == b'\xff'*len(ring_packet), 'Ring fixture overlaps known data')
        rom[offset:offset+len(ring_packet)] = ring_packet
    if args.mode in ('factory-read', 'startup-wait', 'mpu-handshake', 'picture-runtime', 'file-manager'):
        from fixture_750d_properties import build
        factory_record = next(r for r in parse_records(data) if r['number'] == 3)
        factory_start = int(factory_record['payload_offset'], 16)
        packets, property_values, property_metadata = build(
            data[factory_start:factory_start+factory_record['bytes']], property_fixture != 'empty',
            runtime=args.mode in ('picture-runtime', 'file-manager'), file_number=number_choice == 'zero',
            storage=storage_choice == 'zero', movie_system=movie_ingress == 'zero')
        for address, packet in packets:
            require(any(int(hole['start'], 16) <= address and address+len(packet) <= int(hole['end_exclusive'], 16)
                        for hole in coverage['holes']), 'Property fixture must stay inside a known ROM gap')
            offset = address-0xfc000000
            require(rom[offset:offset+len(packet)] == b'\xff'*len(packet), 'Property fixture overlaps known data')
            rom[offset:offset+len(packet)] = packet
    (output / '750D/ROM1.BIN').write_bytes(rom)
    serial_data = bytearray(0x800000)
    if args.mode == 'serial-read':
        from observe_750d_qemu_serial_read import pattern
        serial_data[0x20000:0x20040] = pattern()
    (output / '750D/SFDATA.BIN').write_bytes(serial_data)
    (output / 'cf.img').write_bytes(b'\x00' * 0x100000)
    sd_metadata = None
    if sd_choice is not None:
        sd_metadata = {'choice': 'absent', 'physical_media_accessed': False}
        if sd_choice != 'absent':
            from fixture_750d_sd import create
            sd_metadata = create(output/'sd.img', sd_choice == 'fat16')
    # Decode the real entry literals, not replacement source/destination values.
    words = struct.unpack_from('<11I', application, 0x104)
    copies = []
    for index in (1, 4, 7):
        source, destination, end = words[index:index+3]
        size = (end-destination+3) & ~3
        require(0 < size < 0x100000 and 0xfe0a0000 <= source < source+size <= 0xfe0a0000+len(application),
                'Unexpected startup relocation literals')
        copies.append((source, destination, size))
    bss_start, bss_end = words[9], words[10]
    require(bss_start == 0x3a3a0 and bss_end == 0x8f994, 'Unexpected BSS literals')
    report = {'mode': args.mode, 'qemu_version': version, 'qemu_sha256': digest(binary.read_bytes()),
              'records_sha256': digest(data), 'normal_camera_boot': False,
              'synthetic_rom_holes': 'FF', 'synthetic_serial_flash': '8 MiB zeros',
              'synthetic_cf': '1 MiB zeros', 'initial_ram': 'QEMU zero reset',
              'firmware_instructions_patched': False,
              'initial_pc_override': hex(0x100200 if line_prelude else 0x100000 if fixture else 0xfe0a0000),
              'mpu_fixture_sha256': digest(fixture) if fixture else None,
              'stages': [], 'passed': False, 'camera_accessed': False, 'raw_frame_acquired': False}
    if args.mode == 'serial-read':
        report['synthetic_serial_flash'] = '8 MiB zeros except owned 64-byte pattern at offset 20000'
        report['serial_flash_sha256'] = digest(serial_data)
    if args.mode in ('factory-read', 'startup-wait', 'mpu-handshake', 'picture-runtime', 'file-manager'):
        report['synthetic_rom_holes'] = 'FF except three explicitly artificial property packets listed below'
        report['property_fixture'] = property_metadata
        report['rom1_sha256'] = digest(rom)
    if args.mode in ('mpu-handshake', 'picture-runtime', 'file-manager'):
        report['mpu_line_fixture'] = {'choice': line_choice,
                                      'prelude_sha256': digest(line_prelude) if line_prelude else None,
                                      'owned_initial_mmio_write': {'address': '0xd20b0884', 'value': '0x10000'}
                                      if line_prelude else None,
                                      'recovered_camera_reset_state': False}
    if args.mode == 'error-chain':
        report['ring_fixture'] = ring_fixture
        report['rom1_sha256'] = digest(rom)
        if ring_packet is not None:
            report['synthetic_rom_holes'] = 'FF except owned empty 24-byte RING package at FD100000'
            report['ring_packet_hex'] = ring_packet.hex()
            report['ring_packet_contains_calibration_values'] = False
    command = [str(binary), '-M', '750D', '-display', 'none', '-serial', 'file:'+str(output/'uart.log'),
               '-monitor', 'none', '-S', '-gdb', 'unix:'+str(output/'gdb.sock')+',server,nowait',
               '-no-user-config', '-nodefaults', '-drive', 'if=ide,format=raw,file='+str(output/'cf.img'),
               '-d', 'guest_errors,unimp,int', '-D', str(output/'exceptions.log')]
    if sd_metadata is not None:
        report['synthetic_sd'] = sd_metadata
        if sd_choice != 'absent':
            command.extend(['-drive', 'if=sd,format=raw,snapshot=on,file='+str(output/'sd.img')])
    remote = None
    with (output/'stderr.log').open('w') as log:
        environment = {**os.environ, 'QEMU_EOS_WORKDIR': str(output)}
        # Prevent a surrounding shell setting from silently altering any baseline.
        environment.pop('QEMU_EOS_750D_SIO_ALIGNMENT', None)
        environment.pop('QEMU_EOS_750D_MOVIE_FIXTURE', None)
        environment.pop('QEMU_EOS_750D_SD_PIN_FIXTURE', None)
        if sd_pin is not None:
            environment['QEMU_EOS_750D_SD_PIN_FIXTURE'] = sd_pin
        if movie_ingress is not None:
            environment['QEMU_EOS_750D_MOVIE_FIXTURE'] = '1'
        if args.mode == 'serial-read':
            environment['QEMU_EOS_750D_SIO_ALIGNMENT'] = '1' if alignment == 'on' else '0'
        proc = subprocess.Popen(command, stdout=log, stderr=log, preexec_fn=child_limits, env=environment)
        try:
            remote = Remote(output/'gdb.sock')
            report['initial_registers'] = remote.registers()
            require(report['initial_registers']['pc'] == '0xffffffff', 'Expected absent initial vector marker')
            if fixture:
                remote.write(0x100000, fixture)
                if line_prelude:
                    remote.write(0x100200, line_prelude)
                for _, destination, size in copies:
                    remote.write(destination, b'\xa5'*size)
                remote.write(bss_start, b'\xa5'*(bss_end-bss_start))
                report['initial_ram'] = 'Copy destinations and BSS poisoned A5; remaining QEMU zero reset'
            remote.set_pc(0x100200 if line_prelude else 0x100000 if fixture else 0xfe0a0000)
            if fixture:
                for address in (0xfe0a0000, 0xfe0ccfcc, 0xfe0a00a8, 0xfe0ccfec):
                    report['stages'].append({'breakpoint': hex(address), **remote.until(address)})
                verified = []
                for source, destination, size in copies:
                    actual = remote.read(destination, size)
                    expected = application[source-0xfe0a0000:source-0xfe0a0000+size]
                    require(actual == expected, f'Native relocation mismatch at {destination:x}')
                    verified.append({'source': hex(source), 'destination': hex(destination),
                                     'bytes': size, 'sha256': digest(actual)})
                require(remote.read(bss_start, bss_end-bss_start) == bytes(bss_end-bss_start),
                        'Native BSS clear mismatch')
                require(remote.read(0xfe0a0000, 0x130) == application[:0x130], 'Entry code changed')
                report['verified_relocations'] = verified
                report['bss_clear'] = {'start': hex(bss_start), 'bytes': bss_end-bss_start, 'verified': True}
                report['entry_code_unchanged'] = True
                regs = remote.until(0x80000f78)
                report['stages'].append({'breakpoint': '0x80000f78', **regs})
                require(regs['r1'] == '0xfe0cd215', 'Unexpected native init-task pointer')
                params = struct.unpack('<30I', remote.read(int(regs['r0'], 16), 120))
                names = ('sys_mem_start', 'sys_mem_len', 'user_mem_start', 'user_mem_len',
                         'sys_objs_start', 'sys_objs_end', 'prio_max', 'task_max')
                report['native_kernel_parameters'] = {name: hex(value) for name, value in zip(names, params)}
                require(params[2] == 0x1cc400, 'Unexpected user memory start')
                report['stages'].append({'breakpoint': '0xfe0cd214', **remote.until(0xfe0cd214)})
                report['native_init_task_dispatched'] = True
                for address in (0xfe0cd21c, 0xfe0cd230, 0xfe0cd248, 0xfe0cd256,
                                0xfe0cd264, 0xfe0cd274, 0xfe0cd284, 0xfe0cd292, 0xfe0cdd36):
                    report['stages'].append({'breakpoint': hex(address), **remote.until(address)})
                report['native_init_task_handoff_reached'] = True
                if args.mode in ('startup', 'startup-gap', 'properties', 'serial-read', 'error-chain', 'factory-read', 'startup-wait', 'mpu-handshake', 'picture-runtime', 'file-manager'):
                    report['stages'].append({'breakpoint': '0xfe1756a8', **remote.until(0xfe1756a8)})
                    if args.mode == 'startup-gap':
                        try:
                            remote.until(0xfe0cddde)
                        except RuntimeError as error:
                            require(str(error).startswith('Timeout before'), 'Unexpected mapper failure')
                            regs = remote.last_timeout_registers
                            require(0xfe17572c <= int(regs['pc'], 16) < 0xfe175772,
                                    'Expected incomplete-map ordering loop')
                            report['expected_mapper_timeout'] = regs
                            report['native_mapper_returned'] = False
                        else:
                            raise ValueError('Gap fixture unexpectedly completed the native map')
                    else:
                        report['stages'].append({'breakpoint': '0xfe0cddde', **remote.until(0xfe0cddde)})
                        report['native_mapper_returned'] = True
                        report['native_address_map'] = native_memory_map(remote, application)
                        movie_created = None
                        if movie_source or movie_ingress is not None:
                            from observe_750d_qemu_movie_source import creation
                            movie_created = creation(remote)
                            report['movie_source_creation'] = movie_created
                        ingress_observer = None
                        if movie_ingress is not None:
                            from observe_750d_qemu_movie_ingress import MovieIngress
                            ingress_observer = MovieIngress(remote, movie_ingress, sd_pin)
                        if args.mode == 'properties':
                            from observe_750d_qemu_properties import observe
                            report['property_sources'] = observe(remote)
                        if args.mode == 'error-chain':
                            from observe_750d_qemu_startup_error import observe
                            report['startup_error'] = observe(remote,output,ring_fixture == 'empty')
                        if args.mode == 'factory-read':
                            from observe_750d_qemu_factory_read import observe
                            report['factory_read'] = observe(remote, property_values, property_fixture == 'factory-remap')
                        elif args.mode == 'startup-wait':
                            from observe_750d_qemu_startup_wait import observe
                            report['startup_wait'] = observe(remote)
                        elif args.mode == 'mpu-handshake':
                            from observe_750d_qemu_mpu_handshake import observe
                            report['mpu_handshake'] = observe(remote, line_choice == 'high')
                        elif args.mode == 'picture-runtime':
                            from observe_750d_qemu_mpu_handshake import observe
                            report['picture_runtime'] = observe(remote, True, property_values)
                        elif args.mode == 'file-manager':
                            from observe_750d_qemu_mpu_handshake import observe
                            from observe_750d_qemu_file_manager import observe as observe_fm
                            def phase_hook(remote, runtime, owner, dispatch, descriptor):
                                if ingress_observer is not None:
                                    runtime['native_handshake']['peer_reply_source'] = 'Generic peer plus explicit owned movie packet'
                                    result = ingress_observer.finish(movie_created)
                                    result['native_runtime_before_movie'] = runtime
                                    return result
                                return observe_fm(remote, runtime, owner, dispatch, descriptor, output, sd_choice,
                                                  number_choice == 'zero', storage_choice, movie_created)
                            report['file_manager'] = observe(remote, True, property_values, phase_hook=phase_hook)
                            if movie_ingress is not None:
                                report['file_manager']['peer_reply_source'] = 'Generic peer plus explicit owned movie packet'
                                report['movie_ingress_fixture'] = {'choice': movie_ingress,
                                    'peer_binary_sha256': PEER_SHA256, 'camera_capture': False,
                                    'patch': 'experimental/qemu_750d_movie_peer.patch'}
                                if sd_pin is not None:
                                    report['sd_pin_fixture'] = {'choice': sd_pin, 'patch': 'experimental/qemu_750d_sd_pin.patch', 'recovered_camera_state': False}
                        elif args.mode == 'serial-read':
                            from observe_750d_qemu_serial_read import observe
                            report['serial_read'] = observe(remote, alignment == 'on')
                        else:
                            regs = remote.run_until_uart(output/'uart.log', b'Not Exist Valid ComboPackages')
                            report['property_failure_stop'] = regs
                            uart = (output/'uart.log').read_bytes()
                            report['uart_observations'] = {
                                'board_ready': b'K393 READY' in uart,
                                'firmware_110': b'K393 ICU Firmware Version 1.1.0' in uart,
                                'serial_flash_install': b'InstallSerialFlash' in uart,
                                'missing_valid_combo_packages': b'Not Exist Valid ComboPackages' in uart,
                            }
                            require(all(report['uart_observations'].values()), 'Incomplete native startup UART markers')
            else:
                for step in range(160):
                    require(remote.command('s').startswith('T05'), 'Unexpected step stop')
                    regs = remote.registers()
                    report['stages'].append({'step': step+1, **regs})
                    if not 0xfe0a0000 <= int(regs['pc'], 16) < 0xfe0a0130:
                        break
                last = report['stages'][-1]
                require(int(last['cpsr'], 16) & 31 == 0x17, 'Expected abort-mode negative control')
                require(int(last['pc'], 16) < 0x38, 'Expected low-vector negative control')
            report['qemu_running_at_observation_end'] = proc.poll() is None
            require(report['qemu_running_at_observation_end'], 'QEMU exited before observation completed')
            report['passed'] = True
        except Exception as error:
            report['error'] = f'{type(error).__name__}: {error}'
        finally:
            if remote:
                remote.sock.close()
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
    exceptions = (output/'exceptions.log').read_text()
    report['prefetch_abort_observed'] = 'Prefetch Abort' in exceptions
    if args.mode == 'reset':
        report['passed'] &= 'IFSR 0xd IFAR 0xfe0a00a0' in exceptions
    else:
        report['passed'] &= not any(name in exceptions for name in ('Prefetch Abort', 'Data Abort', 'Undefined Instruction'))
    report['irq_exceptions_observed'] = exceptions.count('Taking exception 5 [IRQ]')
    report['limits'] = 'Explicit application-entry/MPU experiment, not reset boot or recovered MPU/cache state. '
    report['limits'] += 'MPU mode stops at the init_task final handoff FE0CDD36 after native kernel/setup work. '
    report['limits'] += 'No later startup/menu, ML, sensor, RAW ownership or real cache validation.'
    if args.mode in ('startup', 'startup-gap', 'properties'):
        report['limits'] = ('Synthetic startup-map comparison. No Canon code patches or forced helper returns. '
                            'startup-gap expects a mapper timeout; startup expects mapper return plus a real '
                            'missing-property-package error, not full camera startup. ROM holes and serial flash '
                            'remain artificial. No GUI, ML execution, sensor frame, ownership or cache proof.')
    if args.mode == 'properties':
        report['limits'] = ('Task/frame-qualified observations of original native property startup under '
                            'synthetic assets. Factory data selection succeeds; separate missing-ROM and '
                            'zero-filled serial-flash failures are retained. No host property-state writes, '
                            'camera boot completion, GUI, ML execution, sensor frame or cache proof.')
    if args.mode == 'serial-read':
        report['limits'] = report.get('serial_read', {}).get('limits', 'Serial read experiment failed before observation.')
    if args.mode == 'error-chain':
        report['limits'] = report.get('startup_error', {}).get('limits', 'Startup error-chain experiment failed.')
    if args.mode == 'factory-read':
        report['limits'] = report.get('factory_read', {}).get('limits', 'Factory fixture experiment failed.')
    if args.mode == 'startup-wait':
        report['limits'] = report.get('startup_wait', {}).get('limits', 'Startup wait experiment failed.')
    if args.mode == 'mpu-handshake':
        report['limits'] = report.get('mpu_handshake', {}).get('limits', 'MPU handshake experiment failed.')
    if args.mode == 'picture-runtime':
        report['limits'] = report.get('picture_runtime', {}).get('limits', 'Runtime property experiment failed.')
    if args.mode == 'file-manager':
        report['limits'] = report.get('file_manager', {}).get('limits', 'FileMgr experiment failed.')
        if sd_choice != 'absent':
            from fixture_750d_sd import sha256
            unchanged = sha256(output/'sd.img') == sd_metadata['sha256']
            report['synthetic_sd']['backing_image_unchanged'] = unchanged
            report['passed'] &= unchanged
    (output/'report.json').write_text(json.dumps(report, indent=2)+'\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--records', type=Path, required=True)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--mode', choices=('reset', 'mpu', 'startup', 'startup-gap', 'properties', 'serial-read', 'error-chain', 'factory-read', 'startup-wait', 'mpu-handshake', 'picture-runtime', 'file-manager'), required=True)
    parser.add_argument('--sio-alignment', choices=('off', 'on'))
    parser.add_argument('--ring-fixture', choices=('absent', 'empty'))
    parser.add_argument('--property-fixture', choices=('empty', 'factory-remap', 'runtime-neutral'))
    parser.add_argument('--mpu-line-fixture', choices=('absent', 'high'))
    parser.add_argument('--mpu-line-prelude', type=Path)
    parser.add_argument('--sd-fixture', choices=('absent', 'blank', 'fat16'))
    parser.add_argument('--file-number-fixture', choices=('absent', 'zero'))
    parser.add_argument('--storage-fixture', choices=('absent', 'zero'))
    parser.add_argument('--movie-source', action='store_true')
    parser.add_argument('--movie-ingress', choices=('absent', 'zero'))
    parser.add_argument('--sd-pin-fixture', choices=('low', 'high'))
    parser.add_argument('--mpu-fixture', type=Path)
    args = parser.parse_args()
    try:
        report = run(args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(2, f'{error}\n')
    print(json.dumps(report, indent=2))
    if not report['passed']:
        parser.exit(1)


if __name__ == '__main__':
    main()
