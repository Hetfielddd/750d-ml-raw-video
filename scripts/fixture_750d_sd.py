# SPDX-License-Identifier: GPL-2.0-or-later
"""Create a new owned 64 MiB test file; never format an existing file/device."""
import hashlib
import struct

SECTOR = 512
SECTORS = 131072
START = 2048
FAT_SECTORS = 126


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024*1024), b''):
            digest.update(block)
    return digest.hexdigest()


def create(path, formatted):
    volume = SECTORS-START
    mbr = bytearray(SECTOR)
    mbr[446:462] = struct.pack('<B3sB3sII', 0, b'\xfe\xff\xff', 6,
                               b'\xfe\xff\xff', START, volume)
    mbr[510:] = b'\x55\xaa'
    boot = bytearray(SECTOR)
    boot[:11] = b'\xeb\x3c\x90CODX750D'
    struct.pack_into('<HBHBHHBHHHII', boot, 11, SECTOR, 4, 1, 2, 512, 0,
                     0xf8, FAT_SECTORS, 63, 255, START, volume)
    boot[36:39] = b'\x80\x00\x29'
    struct.pack_into('<I', boot, 39, 0x750d2026)
    boot[43:54] = b'750DTEST   '
    boot[54:62] = b'FAT16   '
    boot[510:] = b'\x55\xaa'
    fat = bytearray(FAT_SECTORS*SECTOR)
    fat[:4] = b'\xf8\xff\xff\xff'
    # Exclusive creation is essential: existing images, files and devices fail.
    with path.open('xb') as output:
        output.truncate(SECTORS*SECTOR)
        if formatted:
            output.seek(0)
            output.write(mbr)
            output.seek(START*SECTOR)
            output.write(boot)
            for sector in (START+1, START+1+FAT_SECTORS):
                output.seek(sector*SECTOR)
                output.write(fat)
            output.seek((START+1+FAT_SECTORS*2)*SECTOR)
            output.write(b'750DTEST   '+b'\x08'+bytes(20))
    return {'choice': 'fat16' if formatted else 'blank', 'bytes': SECTORS*SECTOR,
            'sha256': sha256(path), 'partition_start_sector': START if formatted else None,
            'filesystem': 'Owned minimal FAT16 volume' if formatted else None,
            'guest_writes_use_temporary_snapshot': True, 'physical_media_accessed': False}
