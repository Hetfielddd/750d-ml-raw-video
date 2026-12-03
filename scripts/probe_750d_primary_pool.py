# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute primary pool selection/retirement and EVF branch admission.

All pool storage, statuses and caller flags are supplied. No allocator, image
memory, physical device, sensor completion or exclusive frame lease is modeled.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from decrypt_750d_fir import MAIN_SHA256


def probe(data):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_R0,
                                   UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR)
    base, storage, stack, stop = 0xfe0a0000, 0x100000, 0x108000, 0x109000
    signature = struct.unpack_from('<I', data, 0xfea558c8-base)[0]
    getter, advance = 0xfe2cedbc, 0xfe2ceec0
    ring, evf = 0x27130, storage+0x800
    ranges = ((getter, advance), (advance, 0xfe2cef94), (0xfe2cec10, 0xfe2cec3e),
              (0xfe2b911a, 0xfe2b914a), (0xfe2b91c8, 0xfe2b91e2),
              (0xfe2b91ea, 0xfe2b9204), (0xfe2b9278, 0xfe2b9280),
              (0xfe2b92a8, 0xfe2b92ae), (0xfe2b91e2, 0xfe2b91e8),
              (0xfe2b9160, 0xfe2b9166),
              (0xfe26dad4, 0xfe26db18), (0xfe309f14, 0xfe309fae))
    # Logger bodies are omitted at exact original continuations. Instructions
    # after each cut set their own return values; no helper success is supplied.
    logs_allowed = {0xfe2ceeb2, 0xfe2cee7e, 0xfe2cef38, 0xfe2cef78, 0xfe26daee}

    def machine():
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        uc.mem_map(base, (len(data)+4095)&~4095, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(base, data)
        for page in (0x27000, 0x2b000, 0x6b000):
            uc.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(storage, 0x9000, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
        errors, reached, boundaries, calls, logs, writes = [], [], [], [], [], []

        def put(address, value):
            uc.mem_write(address, struct.pack('<I', value))

        def words(address, count=1):
            return list(struct.unpack('<'+'I'*count, uc.mem_read(address, 4*count)))

        put(0x2b29c, 1)

        def setup(index, statuses, current):
            owner=storage+index*0x100
            entries=owner+0x40
            order=owner+0x80
            pointers=[0x5c000000+index*0x100000+i*0x10000 for i in range(len(statuses))]
            put(0x6b4e4+index*4, owner)
            put(owner, signature)
            put(owner+8, entries)
            put(owner+12, order)
            put(owner+16, len(statuses))
            put(owner+20, current)
            put(owner+28, 0xffffffff)
            for i, (pointer, status) in enumerate(zip(pointers, statuses)):
                put(entries+i*8, pointer)
                put(entries+i*8+4, status)
                put(order+i*4, i)
            return owner, entries, order, pointers

        def code_guard(emulator, address, size, _):
            if address in (getter, advance, 0xfe26dad4, 0xfe26daf8):
                calls.append(hex(address))
            if address in boundaries:
                reached.append(address)
                emulator.emu_stop()
            elif not any(lo <= address < address+size <= hi for lo, hi in ranges):
                errors.append(f'Unexpected primary-pool code {address:#x}')
                emulator.emu_stop()

        def read_guard(emulator, _access, address, size, _value, _):
            if not (base <= address < address+size <= base+len(data)
                    or storage <= address < address+size <= storage+0x9000
                    or 0x6b4e4 <= address < address+size <= 0x6b4e4+24
                    or address == 0x2b29c and size == 4
                    or ring <= address < address+size <= ring+72):
                errors.append(f'Unexpected primary-pool read {address:#x}/{size}')
                emulator.emu_stop()

        def write_guard(emulator, _access, address, size, _value, _):
            allowed = (stack-256 <= address < address+size <= stack+300
                       or (address, size) in ((ring+24, 4), (ring+28, 4))
                       or 0x6b31c+84 <= address < address+size <= 0x6b31c+292)
            for index in (2, 3):
                owner=storage+index*0x100
                allowed |= ((address, size) in ((owner+20, 4), (owner+28, 4))
                            or owner+0x80 <= address < address+size <= owner+0x90
                            or size == 4 and address in [owner+0x44+i*8 for i in range(4)])
            if not allowed:
                errors.append(f'Unexpected primary-pool write {address:#x}/{size}')
                emulator.emu_stop()
            writes.append((address, size))

        for kind, hook in ((UC_HOOK_CODE, code_guard), (UC_HOOK_MEM_READ, read_guard),
                           (UC_HOOK_MEM_WRITE, write_guard)):
            uc.hook_add(kind, hook)

        def run(entry, end=stop):
            uc.reg_write(UC_ARM_REG_SP, stack)
            uc.reg_write(UC_ARM_REG_LR, stop|1)
            for _ in range(12):
                reached.clear()
                boundaries[:] = [end, 0xfe3ce0fc]
                uc.emu_start(entry|1, 0xffffffff, count=512, timeout=500000)
                if errors or len(reached) != 1:
                    raise RuntimeError(errors or 'Primary-pool stage did not reach its boundary')
                if reached == [end]:
                    return uc.reg_read(UC_ARM_REG_R0)
                entry=uc.reg_read(UC_ARM_REG_LR)&~1
                if entry not in logs_allowed:
                    raise RuntimeError(f'Unreviewed primary-pool logger continuation {entry:#x}')
                logs.append(hex(entry))
            raise RuntimeError('Too many primary-pool logging cuts')

        return uc, put, words, setup, run, calls, writes

    selections=[]
    # Current statuses 2/3/4 trigger a forward search; zero and >=5 are reusable.
    controls=[(f'direct_{status}', [status, 2, 3, 4], 0, 0)
              for status in (0, 1, 5, 6, 0xffffffff)]
    controls += [('skip_busy', [2, 3, 4, 0], 0, 3),
                 ('reusable_five', [3, 4, 5, 2], 0, 2),
                 ('wrap', [0, 2, 4, 3], 3, 0),
                 ('all_busy', [2, 3, 4, 1], 0, None)]
    for name, statuses, current, selected in controls:
        uc, put, words, setup, run, calls, writes=machine()
        owner, entries, order, pointers=setup(3, statuses, current)
        before=bytes(uc.mem_read(owner, 0x90))
        uc.reg_write(UC_ARM_REG_R0, 3)
        result=run(getter)
        expected=statuses.copy()
        if selected is None:
            if result != 0 or bytes(uc.mem_read(owner, 0x90)) != before:
                raise RuntimeError('Exhausted pool changed its entries or returned a pointer')
        else:
            expected[selected]=1
            if (result != pointers[selected] or words(owner+20) != [selected]
                    or [words(entries+i*8+4)[0] for i in range(4)] != expected):
                raise RuntimeError('Native primary-pool selection mismatch')
        if words(order, 4) != list(range(4)) or uc.reg_read(UC_ARM_REG_SP) != stack:
            raise RuntimeError('Pool selection changed ordering or caller stack')
        selections.append({'case':name,'supplied_statuses':statuses,'initial_index':current,
                           'selected_index':selected,'returned_zero':result == 0,'passed':True})

    retirements=[]
    for current in (0, 3):
        for status in (0, 1, 2, 3, 4, 5):
            uc, put, words, setup, run, calls, writes=machine()
            statuses=[2]*4
            statuses[current]=status
            owner, entries, order, pointers=setup(3, statuses, current)
            before=bytes(uc.mem_read(owner, 0x90))
            uc.reg_write(UC_ARM_REG_R0, 3)
            result=run(advance)
            accepted=status in (1, 4)
            if accepted:
                statuses[current]=5
                if (result != 0 or words(owner+20) != [(current+1)%4]
                        or words(owner+28) != [current]
                        or words(order,4) != [i for i in range(4) if i != current]+[current]
                        or [words(entries+i*8+4)[0] for i in range(4)] != statuses):
                    raise RuntimeError('Native primary-pool retirement mismatch')
            elif result != 1 or bytes(uc.mem_read(owner,0x90)) != before:
                raise RuntimeError('Rejected primary-pool retirement changed manager state')
            if uc.reg_read(UC_ARM_REG_SP) != stack:
                raise RuntimeError('Pool retirement did not restore its stack')
            retirements.append({'initial_index':current,'supplied_current_status':status,
                                'accepted':accepted,'passed':True})

    uc, put, words, setup, run, calls, writes=machine()
    owner, entries, order, pointers=setup(3,[0]*4,0)
    reuse=[]
    for step in range(6):
        current=step%4
        uc.reg_write(UC_ARM_REG_R0,3)
        first=run(getter)
        uc.reg_write(UC_ARM_REG_R0,3)
        repeated=run(getter)
        if first != pointers[current] or repeated != first:
            raise RuntimeError('Repeated native getters changed the current pointer')
        uc.reg_write(UC_ARM_REG_R0,3)
        if run(advance) != 0 or words(owner+20) != [(current+1)%4]:
            raise RuntimeError('Primary-pool repeated retirement failed')
        reuse.append({'step':step,'selected_index':current,
                      'repeated_get_returned_same_pointer':True,
                      'pointer_reused_after_wrap':step >= 4,'passed':True})

    admissions=[]
    admission_controls=[('normal',flag,enabled,[1,0,0,0],0)
                        for flag in (0,1,4) for enabled in (0,1)]
    admission_controls += [('wrap',1,1,[0,0,0,1],3),
                           ('exhausted_get',0,1,[2,3,4,1],0),
                           ('rejected_advance_and_exhausted_get',1,1,[2,3,4,1],0),
                           ('rejected_advance_but_search_succeeds',1,1,[2,3,0,4],0)]
    for name, advance_flag, pool23_flag, statuses, initial in admission_controls:
        uc, put, words, setup, run, calls, writes=machine()
        owners=[]
        for index in (2,3):
            owners.append(setup(index, statuses, initial))
        put(evf+52, advance_flag)
        put(evf+80, pool23_flag)
        put(evf+84, 0)  # Other pool path deliberately excluded.
        put(evf+104, 0)
        ring_pointers=[0x5d000000+i*0x10000 for i in range(4)]
        put(ring+24, initial)
        put(ring+28, 0xa5a5a5a5)
        for i,pointer in enumerate(ring_pointers): put(ring+40+i*4,pointer)
        uc.mem_write(stack+192, bytes([0xdb])*76)
        uc.reg_write(UC_ARM_REG_R4, evf)
        end=(0xfe2b914a if pool23_flag else
             0xfe2cd898 if advance_flag else 0xfe2cd916)
        run(0xfe2b911a, end)
        published=None
        if pool23_flag:
            retired=bool(advance_flag and statuses[initial] in (1,4))
            expected_statuses=statuses.copy()
            if retired: expected_statuses[initial]=5
            current=(initial+1)%4 if retired else initial
            selected=current
            if expected_statuses[current] in (2,3,4):
                selected=next((i for offset in range(4)
                               if expected_statuses[i := (current+offset)%4] == 0
                               or expected_statuses[i] >= 5),None)
            if selected is not None: expected_statuses[selected]=1
            ring_selected=(initial+int(bool(advance_flag)))%4
            expected_calls=([hex(advance),hex(getter)]*2+
                            ['0xfe26daf8','0xfe26dad4'] if advance_flag else
                            [hex(getter)]*2+['0xfe26dad4'])
            expected=[owners[0][3][selected] if selected is not None else 0,
                      owners[1][3][selected] if selected is not None else 0,
                      0xdbdbdbdb,ring_pointers[ring_selected]]
            if words(stack+212,4) != expected or calls != expected_calls:
                raise RuntimeError('EVF pool/ring branch or pointer packet mismatch')
            for owner,entries,order,pointers in owners:
                if (words(owner+20) != [selected if selected is not None else current]
                        or [words(entries+i*8+4)[0] for i in range(4)] != expected_statuses
                        or words(owner+28) != [initial if retired else 0xffffffff]):
                    raise RuntimeError('EVF branch did not retain native primary-pool changes')
            if (words(ring+24) != [ring_selected] or
                    words(ring+28) != [ring_pointers[initial] if advance_flag else 0xa5a5a5a5]):
                raise RuntimeError('EVF branch did not retain native secondary-ring changes')
            # Separate caller cut: retain the actual packet and invoke the
            # complete original publisher. No full EVF-handler claim.
            uc.reg_write(UC_ARM_REG_R0,stack+192)
            run(0xfe309f14)
            published=words(0x6b390+104,3)
            if published != [expected[1],expected[0],expected[3]]:
                raise RuntimeError('Native publisher changed pool/ring address provenance')
        elif calls or words(stack+212,4) != [0xdbdbdbdb]*4:
            raise RuntimeError('Disabled pool23 branch selected a pool or changed address fields')
        if uc.reg_read(UC_ARM_REG_SP) != stack:
            raise RuntimeError('EVF caller did not retain its supplied frame depth')
        admissions.append({'case':name,'supplied_owner_52':advance_flag,
                           'supplied_owner_80':pool23_flag,'initial_index':initial,
                           'supplied_pool_statuses':statuses,
                           'native_pool23_path':bool(pool23_flag),
                           'advance_calls_before_get':bool(pool23_flag and advance_flag),
                           'primary_retirement_accepted':retired if pool23_flag else None,
                           'selected_primary_index':selected if pool23_flag else None,
                           'selected_secondary_index':ring_selected if pool23_flag else None,
                           'stopped_before':hex(end),'native_calls':calls,
                           'published_address_fields':list(map(hex,published)) if published else None,
                           'passed':True})
    return {'main_code_sha256':MAIN_SHA256,'passed':True,'selections':selections,
            'retirements':retirements,'repeated_get_and_reuse':reuse,'evf_admissions':admissions,
            'native_calls_stubbed':False,'physical_or_pixel_memory_mapped':False,
            'camera_binding_enabled':False,'completed_frame_or_lease_validated':False,
            'limits':'Supplied pool headers, entries/statuses/order, initial indices, '
                     'secondary ring and EVF owner flags. Original getter, retirement, '
                     'ordering helper, EVF admission and separate publisher execute with reviewed '
                     'logger continuations. No allocator, full EVF handler, physical '
                     'timing, sensor/DMA completion, cache or exclusive image lease.'}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record',type=Path)
    args=parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()),indent=2))


if __name__ == '__main__':
    main()
