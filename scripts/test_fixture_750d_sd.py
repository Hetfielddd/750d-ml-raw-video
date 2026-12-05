# SPDX-License-Identifier: GPL-2.0-or-later
import struct
import tempfile
import unittest
from pathlib import Path

from fixture_750d_sd import create, sha256


class VirtualSdTests(unittest.TestCase):
    def test_fat16_geometry_and_empty_root(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'owned.img'
            metadata = create(path, True)
            with path.open('rb') as image:
                mbr = image.read(512)
                self.assertEqual(mbr[510:], b'\x55\xaa')
                self.assertEqual(mbr[450], 6)
                start, sectors = struct.unpack_from('<II', mbr, 454)
                self.assertEqual((start+sectors)*512, path.stat().st_size)
                image.seek(start*512)
                boot = image.read(512)
                self.assertEqual(boot[510:], b'\x55\xaa')
                bps = struct.unpack_from('<H', boot, 11)[0]
                spc = boot[13]
                reserved = struct.unpack_from('<H', boot, 14)[0]
                fats = boot[16]
                root_entries = struct.unpack_from('<H', boot, 17)[0]
                fat_sectors = struct.unpack_from('<H', boot, 22)[0]
                self.assertEqual(struct.unpack_from('<I', boot, 32)[0], sectors)
                root_sectors = (root_entries*32+bps-1)//bps
                clusters = (sectors-reserved-fats*fat_sectors-root_sectors)//spc
                self.assertGreaterEqual(clusters, 4085)
                self.assertLess(clusters, 65525)
                self.assertGreaterEqual(fat_sectors*bps//2, clusters+2)
                image.seek((start+reserved)*bps)
                first = image.read(fat_sectors*bps)
                self.assertEqual(first, image.read(fat_sectors*bps))
                self.assertEqual(first[:4], b'\xf8\xff\xff\xff')
                self.assertFalse(any(first[4:]))
                root = image.read(root_sectors*bps)
                self.assertEqual(root[11], 8)  # Volume label, not a user file.
                self.assertFalse(any(root[32:]))
            self.assertEqual(metadata['sha256'], sha256(path))

    def test_blank_image_and_existing_file_cannot_be_formatted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'blank.img'
            metadata = create(path, False)
            self.assertEqual(path.stat().st_size, 64*1024*1024)
            with path.open('rb') as image:
                for offset in (0, 32*1024*1024, path.stat().st_size-512):
                    image.seek(offset)
                    self.assertEqual(image.read(512), bytes(512))
            with self.assertRaises(FileExistsError):
                create(path, True)
            self.assertEqual(sha256(path), metadata['sha256'])
            existing = Path(directory)/'keep.txt'
            existing.write_bytes(b'keep this existing file')
            with self.assertRaises(FileExistsError):
                create(existing, True)
            self.assertEqual(existing.read_bytes(), b'keep this existing file')


if __name__ == '__main__':
    unittest.main()
