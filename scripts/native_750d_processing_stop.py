# SPDX-License-Identifier: GPL-2.0-or-later
"""Reviewed source ranges and literal-derived expectations for processing stop.

Extra-processing branches are optional; guard words remain supplied as zero.
Register values are commands, not a model of physical peripheral responses.
"""
import struct


TARGETS = (0xfe877b54, 0xfe8d6f1c, 0xfe84384c, 0xfe91ed66,
           0xfe8ddc20, 0xfe8d8978, 0xfe891ee2, 0xfe8d8610,
           0xfe891ee2, 0xfe89541c, 0xfe89b0da, 0xfe89a724,
           0xfe89b0d0, 0xfe89b4d0, 0xfe89b552, 0xfe89b870,
           0xfe89b890, 0xfe89b6f4, 0xfe89ba60, 0xfe897d66)
SOURCE_RANGES = (
    (0xfe8435ba, 0xfe8435be), (0xfe8435c2, 0xfe8435d6),
    (0xfe8435e6, 0xfe8435ea), (0xfe8435f2, 0xfe8435f6),
    (0xfe8435fe, 0xfe84360e), (0xfe843616, 0xfe84362e),
    (0xfe8436a4, 0xfe8436aa), (0xfe8436b8, 0xfe8436c0),
    (0xfe8436ca, 0xfe8436ce), (0xfe843728, 0xfe84373e),
    (0xfe843754, 0xfe843794), (0xfe843802, 0xfe843806),
    (0xfe84380e, 0xfe843812), (0xfe84382a, 0xfe843830),
    (0xfe84384a, 0xfe843850), (0xfe86f080, 0xfe86f08a),
    (0xfe86f890, 0xfe86f894), (0xfe877aea, 0xfe877b58),
    (0xfe891ee2, 0xfe891ee8), (0xfe8924a4, 0xfe8924be),
    (0xfe89541c, 0xfe895434), (0xfe897d66, 0xfe897d80),
    (0xfe89a724, 0xfe89a73e), (0xfe89b0d0, 0xfe89b0e4),
    (0xfe89b4d0, 0xfe89b4da), (0xfe89b552, 0xfe89b55e),
    (0xfe89b6f4, 0xfe89b700), (0xfe89b870, 0xfe89b87c),
    (0xfe89b890, 0xfe89b89c), (0xfe89ba60, 0xfe89ba6c),
    (0xfe8b60fe, 0xfe8b6144), (0xfe8b6154, 0xfe8b615a),
    (0xfe8b61a2, 0xfe8b61c6), (0xfe8d6f1c, 0xfe8d6f26),
    (0xfe8d8610, 0xfe8d861a), (0xfe8d8978, 0xfe8d8982),
    (0xfe8ddc20, 0xfe8ddc32), (0xfe91ed66, 0xfe91ed9c),
    (0xfe937500, 0xfe937512))

ACTIVE_RANGES = (
    (0xfe894358, 0xfe894380), (0xfe894384, 0xfe894394),
    (0xfe894398, 0xfe8943ba), (0xfe8943be, 0xfe8943e0),
    (0xfe8943e4, 0xfe894410), (0xfe894534, 0xfe894540),
    (0xfe894780, 0xfe89479a), (0xfe89479e, 0xfe8947b4),
    (0xfe8947b8, 0xfe8947ba), (0xfe8947be, 0xfe8947e0),
    (0xfe8947e4, 0xfe894804), (0xfe894808, 0xfe894846),
    (0xfe894a82, 0xfe894b0e), (0xfe894d74, 0xfe894d9c),
    (0xfe897d4e, 0xfe897d66), (0xfe897db2, 0xfe897dcc),
    (0xfe898392, 0xfe89839c), (0xfe8988f8, 0xfe898910),
    (0xfe8996b6, 0xfe8996d0), (0xfe8b6144, 0xfe8b6154),
    (0xfe8b615a, 0xfe8b61a2))


def targets(branch40=False, save_tables=False):
    extra = [0xfe8996b6, 0xfe898392, 0xfe8988f8, 0xfe897d4e] if branch40 else []
    if save_tables:
        extra += [0xfe894780] * 4 + [0xfe894ad4] * 4 + [0xfe894534, 0xfe897db2]
    return list(TARGETS[:12]) + extra + list(TARGETS[12:])


def table_sources(data):
    return [struct.unpack_from('<I', data, address - 0xfe0a0000)[0]
            for address in (0xfe894ba8, 0xfe894bb0, 0xfe894bb8, 0xfe894bbc)]


def configuration(data, branch40=False, save_tables=False):
    def word(address):
        return struct.unpack_from('<I', data, address - 0xfe0a0000)[0]
    high = 0x80000000
    a, b = word(0xfe877e8c), word(0xfe877e90)
    stores = [(a, high), (a + 4, high), (a + 12, high), (a - 248, 112),
              (b, high), (b + 84, 0), (b + 92, high), (b + 96, high),
              (b + 156, high), (b + 160, high), (b + 164, 0), (a - 244, high),
              (word(0xfe8d7308), high)]
    # The fixed native call supplies bit 3, selector 0x02000001 and mask 4.
    if word(0xfe8b64ec) != 0x2000001:
        raise RuntimeError('Unexpected native processing-stop selector')
    stores += [(word(0xfe843680) - 220, 0),
               (word(0xfe843630) - 228, high), (word(0xfe843630) - 136, 0),
               (word(0xfe843aa4), high), (word(0xfe843aa8), high),
               (word(0xfe843aa8) + 4, high), (word(0xfe843aac), high),
               (word(0xfe843aac) + 4, high), (word(0xfe843aa8) + 16, 0)]
    a = word(0xfe91ef1c)
    stores += [(a - 4, high), (a + 60, high), (a + 124, high)]
    table = word(0xfe937868)
    stores += [(word(table + 0xfcc82368 + index * 40), high) for index in (0, 1, 2)]
    stores += [(word(0xfe8d8a38), high)]
    a = word(0xfe8b64f0)
    stores += [(a, high), (a | 28, 0), (word(0xfe8d8950), high)]
    a = word(0xfe8b64f4)
    stores += [(a, high), (a | 28, 0)]
    a = word(0xfe8956fc)
    stores += [(a, 1), (a + 4, 0), (word(0xfe89b1ac) - 132, 0)]
    a = word(0xfe89a99c)
    stores += [(a - 88, 1), (a - 84, 0)]
    if branch40:
        a = word(0xfe899794)
        stores += [(a - 132, 1), (a - 68, 1), (word(0xfe8984ac) - 4, 1)]
        for literal in (0xfe898ccc, 0xfe89809c):
            a = word(literal)
            stores += [(a, 1), (a + 4, 0)]
    if save_tables:
        shared, selector = word(0xfe89474c), 0
        for index, block in enumerate((shared - 36, word(0xfe894754) - 24,
                                       word(0xfe894758) - 24, word(0xfe894750) - 24)):
            selector |= 1 << (index * 8)
            stores += [(block + 24, 1), (shared, selector),
                       (block + 16, 1), (block + 16, 0)]
        a = word(0xfe894ba4)
        stores += [(a - 236, high), (a - 244, 0)]
        for literal in (0xfe894bc8, 0xfe894bc4, 0xfe894bc0):
            a = word(literal)
            stores += [(a, high), (a - 8, 0)]
        stores += [(shared + 64, high)]
        a = word(0xfe8980a0)
        stores += [(a + 96, 1), (a + 100, 0)]
    stores.append((word(0xfe89b1ac) - 136, 0))
    for literal, offset in ((0xfe89b5f4, 0), (0xfe89b5f4, 32),
                            (0xfe89ba04, 144), (0xfe89ba04, 176),
                            (0xfe89ba04, 80), (0xfe89be08, 32)):
        stores.append((word(literal) + offset, high))
    a = word(0xfe89809c)
    stores += [(a + 64, 1), (a + 68, 0)]
    return stores
