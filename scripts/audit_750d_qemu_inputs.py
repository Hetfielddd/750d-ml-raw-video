# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only QEMU EOS input audit for the identified 750D 1.1.0 update.

Reports update coverage of the emulator's ROM window. Does not manufacture
ROM images, fill missing bytes, run firmware or infer serial-flash contents.
"""
import argparse
import hashlib
import json
from pathlib import Path

from decrypt_750d_fir import parse_records


FIRMWARE_SIZE = 21117272
FIRMWARE_SHA256 = '7df2f81d098cb27ce315c3e90c665f5d1f01e385cd0793afa237633dca02b644'
ROM_BASE = 0xfc000000
ROM_SIZE = 0x02000000
SF_SIZE = 0x00800000
QEMU_REVISION = '4b667a1d3c08ab7a55835d15ddbd884fa754946d'


def audit(data, rom_dir=None):
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != FIRMWARE_SIZE or digest != FIRMWARE_SHA256:
        raise ValueError('Expected the identified decrypted 750D 1.1.0 record container')
    records = parse_records(data)
    mapped, excluded = [], []
    for record in records:
        start = int(record['destination'], 16)
        end = start + record['bytes']
        if record['tag'] == '0x100' and ROM_BASE <= start < end <= ROM_BASE + ROM_SIZE:
            mapped.append((start, end, record))
        else:
            excluded.append(record['number'])
    mapped.sort(key=lambda item: item[0])
    cursor, holes = ROM_BASE, []
    for start, end, _ in mapped:
        if start < cursor:
            raise ValueError('Overlapping ROM records')
        if cursor < start:
            holes.append({'start': hex(cursor), 'end_exclusive': hex(start), 'bytes': start - cursor})
        cursor = end
    if cursor < ROM_BASE + ROM_SIZE:
        holes.append({'start': hex(cursor), 'end_exclusive': hex(ROM_BASE + ROM_SIZE),
                      'bytes': ROM_BASE + ROM_SIZE - cursor})
    reset_present = any(start <= ROM_BASE and end >= ROM_BASE + 4 for start, end, _ in mapped)
    assets = []
    if rom_dir is not None:
        for name, size in [('ROM1.BIN', ROM_SIZE), ('SFDATA.BIN', SF_SIZE)]:
            path = rom_dir / '750D' / name
            item = {'name': '750D/' + name, 'expected_bytes': size, 'exists': path.is_file()}
            if item['exists']:
                item['bytes'] = path.stat().st_size
                item['size_matches'] = item['bytes'] == size
                # A matching size alone is deliberately not treated as genuine camera data.
            assets.append(item)
    return {
        'model': '750D', 'firmware': '1.1.0', 'qemu_source_revision': QEMU_REVISION,
        'input_bytes': len(data), 'input_sha256': digest,
        'rom_window': {'base': hex(ROM_BASE), 'bytes': ROM_SIZE,
                       'end_exclusive': hex(ROM_BASE + ROM_SIZE)},
        'mapped_records': [{'number': record['number'], 'start': hex(start),
                            'end_exclusive': hex(end), 'bytes': end - start,
                            'sha256': record['sha256']} for start, end, record in mapped],
        'excluded_records': excluded,
        'covered_bytes': sum(end - start for start, end, _ in mapped),
        'uncovered_bytes': sum(hole['bytes'] for hole in holes), 'holes': holes,
        'digic6_initial_pc_word_at_fc000000_present': reset_present,
        'complete_rom_from_update': not holes,
        'serial_flash_reconstructed': False,
        'external_assets': assets,
        'normal_camera_boot_established': False,
        'camera_execution_performed': False, 'raw_frame_acquired': False,
        'limits': [
            'ROM coverage is not progress toward RAW capture or proof of bootability.',
            'Excluded records have no established mapping to the required serial flash.',
            'QEMU initializes DIGIC 6 PC from the word at FC000000; it is absent here.',
            'No zero/FF-filled memory, guessed reset vector or donor flash is substituted.',
            'FC0A0000 is the file-window location; QEMU mirrors ROM into FE000000..FFFFFFFF.',
            'Existing external assets, if any, require identity and content review before use.',
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('record_container', type=Path)
    parser.add_argument('--rom-dir', type=Path, help='Optional QEMU_EOS_WORKDIR to inventory only')
    args = parser.parse_args()
    try:
        result = audit(args.record_container.read_bytes(), args.rom_dir)
    except (ValueError, OSError) as error:
        parser.exit(2, f'{error}\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
