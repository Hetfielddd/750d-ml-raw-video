# SPDX-License-Identifier: GPL-2.0-or-later
"""Check native cached-buffer dump requests against allocation-request sizes.

Explicit formatter/file/allocator cuts; no successful external call is supplied.
No image memory, filesystem, camera, cache coherence or completion is modeled.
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
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                   UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
                                   UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_SP)
    base, raw, current, stack = 0xfe0a0000, 0x2af78, 0x100000, 0x104000
    rx, rw = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
    uc.mem_map(base,(len(data)+4095)&~4095,rx)
    uc.mem_write(base,data)
    uc.mem_map(0x2a000,4096,rw)
    uc.mem_map(current,0x5000,rw)
    def put(a,v): uc.mem_write(a,struct.pack('<I',v))
    def word(a): return struct.unpack('<I',uc.mem_read(a,4))[0]
    regs=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
    def args(): return [uc.reg_read(r) for r in regs]
    ranges=((0xfe308f14,0xfe308f24),(0xfe308f3e,0xfe308f50),
            (0xfe30903e,0xfe309060),(0xfe3090fc,0xfe30912a))
    boundary, reached, errors = [0], [], []
    def code_guard(emulator,a,n,_):
        if a==boundary[0]: reached.append(a);emulator.emu_stop()
        elif not any(lo <= a < a+n <= hi for lo,hi in ranges):
            errors.append(f'Unexpected cached-dump code {a:#x}');emulator.emu_stop()
    def read_guard(emulator,_kind,a,n,_value,_):
        if not (base <= a < a+n <= base+len(data) or raw <= a < a+n <= raw+64
                or current <= a < a+n <= current+16 or stack <= a < a+n <= stack+32):
            errors.append(f'Unexpected cached-dump read {a:#x}/{n}');emulator.emu_stop()
    def write_guard(emulator,_kind,a,n,_value,_):
        if not (a==raw+20 and n==4 or stack <= a < a+n <= stack+32):
            errors.append(f'Unexpected cached-dump write {a:#x}/{n}');emulator.emu_stop()
    for kind,hook in ((UC_HOOK_CODE,code_guard),(UC_HOOK_MEM_READ,read_guard),
                      (UC_HOOK_MEM_WRITE,write_guard)):
        uc.hook_add(kind,hook)
    def run(entry,end):
        boundary[0]=end;reached.clear()
        uc.emu_start(entry|1,0xffffffff,count=128,timeout=500000)
        if errors or reached != [end]: raise RuntimeError(errors or 'Cached-dump boundary not reached')
    uc.reg_write(UC_ARM_REG_SP,stack)
    uc.reg_write(UC_ARM_REG_R4,raw)
    # Enter after the unexecuted semaphore-creation/admission path. Both native
    # allocator calls stop before execution. The message/output storage is supplied.
    run(0xfe308f14,0xfe3f827a)
    first=args()
    if first[1:] != [0xfe308edb,stack+4,0xa5]:
        raise RuntimeError('Unexpected first cached-buffer allocation callback/message')
    put(stack+8,0x5c100000)  # Explicit allocator-output fixture for the second slice.
    run(0xfe308f3e,0xfe3f827a)
    second=args()
    if (second != first or word(raw+20) != 0x5c100000
            or first[0] != 0x6aff0):
        raise RuntimeError('Cached-buffer allocation request size/publication changed')
    allocation_bytes=first[0]
    cases=[]
    for requested in (14,16,17):
        for second_source in (0x5c200000,0):
            put(raw+20,0x5c100000);put(raw+24,second_source)
            put(current+12,16)
            uc.reg_write(UC_ARM_REG_R4,requested)
            uc.reg_write(UC_ARM_REG_R5,raw)
            uc.reg_write(UC_ARM_REG_R6,current)
            uc.reg_write(UC_ARM_REG_R0,0x5c300000)
            # Original depth selection and mode dispatch, with formatter cuts.
            run(0xfe30903e,0xfe465476)
            depth=uc.reg_read(UC_ARM_REG_R4)
            run(0xfe309056,0xfe465476)
            if args()[2] != 0x5c100000:
                raise RuntimeError('Mode-16 formatter did not use the first cached source')
            run(0xfe309106,0xfe308f9c)
            first_dump=args()[:3]
            # The file helper is not executed. This separate continuation does
            # not consume its return; do not invent a successful file operation.
            run(0xfe309116,0xfe465476)
            if args()[2] != second_source:
                raise RuntimeError('Mode-16 formatter did not use the second cached source')
            run(0xfe309120,0xfe308f9c)
            second_dump=args()[:3]
            expected_bytes=0x3d240*depth//8
            if (depth != (16 if requested==16 else 14)
                    or first_dump != [stack+8,0x5c100000,expected_bytes]
                    or second_dump != [stack+8,second_source,expected_bytes]):
                raise RuntimeError('Mode-16 native source/count decisions changed')
            cases.append({'requested_depth':requested,'native_selected_depth':depth,
                          'dump_bytes_per_buffer':expected_bytes,
                          'exceeds_each_allocation_request_by':max(0,expected_bytes-allocation_bytes),
                          'zero_second_source_reaches_file_helper':second_source==0,'passed':True})
    return {'main_code_sha256':MAIN_SHA256,'passed':True,
            'native_allocation_requests':2,'requested_bytes_per_buffer':allocation_bytes,
            'allocation_pointer_output_supplied':True,'cases':cases,
            'allocator_formatter_or_file_calls_executed':False,
            'pixel_or_physical_memory_mapped':False,'camera_binding_enabled':False,
            'limits':'Separate original allocation-request and mode-16 dump slices. '
                     'Supplied current mode, state, message and allocation-output marker. '
                     'Allocation capacity/rounding, real image production, synchronization, '
                     'frame lifetime, cache, file writing and camera execution unvalidated. '
                     'Size comparison is against the requested allocation, not a measured heap block.'}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record',type=Path)
    args=parser.parse_args()
    print(json.dumps(probe(args.main_record.read_bytes()),indent=2))


if __name__=='__main__': main()
