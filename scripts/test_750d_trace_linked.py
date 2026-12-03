# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute linked diagnostic callbacks with explicit host-service test doubles.

This is not camera boot, DryOS, Canon FIO, GUI rendering or sensor emulation.
All produced files stay under a newly created PC test directory.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from inspect_750d_trace import inspect_trace, summarize_trace


def run_case(elf, symbols, output_root, kind):
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ
    from unicorn.arm_const import (UC_CPU_ARM_CORTEX_A9, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                   UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
                                   UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR)
    data=elf.read_bytes()
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
    fields=struct.unpack_from('<HHIIIIIHHHHHH',data,16)
    phoff,phsize,phnum=fields[4],fields[8],fields[9]
    ranges=[]
    for index in range(phnum):
        typ,offset,address,_,filesz,memsz,flags,_=struct.unpack_from('<8I',data,phoff+index*phsize)
        if typ!=1: continue
        if filesz>memsz or offset+filesz>len(data): raise ValueError('Invalid ELF segment')
        lo=address & ~4095; hi=(address+memsz+4095)&~4095
        uc.mem_map(lo,hi-lo)
        uc.mem_write(address,data[offset:offset+filesz])
        ranges.append((lo,hi))
    for address,size in ((0x4000,4096),(0x26000,4096),(0x27000,4096),(0x28000,4096),(0x2a000,4096),(0x6b000,4096),(0x400000,0x10000),(0x500000,4096)):
        uc.mem_map(address,size)
    uc.reg_write(UC_ARM_REG_CPSR,0x13)
    sentinel=0x500000
    registers=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
    files={}; next_handle=[2]; names=[]; notifications=[]; service_calls=[]; failures=[]
    directory=output_root/kind
    directory.mkdir()
    if kind=='preserve_existing':
        (directory/'EVF0000.BIN').write_bytes(b'')
        (directory/'EVF0001.BIN').write_bytes(b'previous-log')
    sent=[False]
    hook_order=[]
    canon_calls=[]
    written=[0]
    fail_write=[kind=='partial_then_retry']
    raw_enabled=0 if kind=='preserve_existing' else 1
    handler_context={'context_unmapped':0xd0000100,'context_null':0,
                     'context_unaligned':0x28002,'global_as_context':0x26b94}.get(kind,0x28000)
    context_reads=[]
    protected=((0x26b94,0x26c40),(0x2af78,0x2afb0),(0x6b31c,0x6b450),
               (0x44f8,0x44fc),(0x4af4,0x4af8),(0x28000,0x28100))

    def cstring(address):
        value=bytearray()
        for i in range(256):
            ch=bytes(uc.mem_read(address+i,1))[0]
            if not ch: return value.decode('ascii')
            value.append(ch)
        raise RuntimeError('Unterminated diagnostic string')

    def path(address):
        name=cstring(address)
        match=re.fullmatch(r'ML/LOGS/(EVF[0-9]{4}\.BIN)',name)
        if not match: raise RuntimeError('Unexpected diagnostic file path')
        target=directory/match[1]
        if target.resolve().parent!=directory.resolve(): raise RuntimeError('Test path escaped its directory')
        return target

    def word(address,value): uc.mem_write(address,struct.pack('<I',value))
    service_names=('NotifyBox','snprintf','FIO_GetFileSize','is_dir','FIO_CreateFile',
                   'FIO_WriteFile','FIO_CloseFile','memcpy','menu_add')
    services={symbols[name]&~1:name for name in service_names}
    services[0x510000]='test_original_transition'
    for address in services:
        if not any(lo<=address<hi for lo,hi in ranges):
            page=address&~4095
            if not any(lo==page for lo,hi in ranges):
                uc.mem_map(page,4096)
                ranges.append((page,page+4096))
        # A valid Thumb return instruction makes each explicit test-double entry decodable.
        uc.mem_write(address,bytes([0x70,0x47]))

    def service(uc,address,size,user):
        if address==sentinel:
            sent[0]=True; uc.emu_stop(); return
        if address in (symbols['ml750d_trace_before'],symbols['ml750d_trace_after']):
            hook_order.append('before' if address==symbols['ml750d_trace_before'] else 'after')
            if address==symbols['ml750d_trace_before']:
                actual=[uc.reg_read(r) for r in registers]
                if actual[1:] != [5,handler_context,0x27000]:
                    raise RuntimeError('Hook did not pass original context/state object to observer')
        if address not in services: return
        name=services[address]; a,b,c,d=[uc.reg_read(r) for r in registers]
        service_calls.append(name)
        result=0
        try:
            if (name.startswith('FIO_') or name=='is_dir') and uc.reg_read(UC_ARM_REG_CPSR)&0x80:
                raise RuntimeError('File service called with IRQs masked')
            if name=='test_original_transition':
                fifth=struct.unpack('<I',uc.mem_read(uc.reg_read(UC_ARM_REG_SP),4))[0]
                if [a,b,d,fifth]!=[0x27000,handler_context,0x2222,0x3333] or c not in (3,4,5):
                    raise RuntimeError('Patched hook changed original transition arguments')
                if uc.reg_read(UC_ARM_REG_CPSR)&0xc0:
                    raise RuntimeError('Observer left interrupts masked around original transition')
                hook_order.append('original'); canon_calls.append(c)
                word(a+28,6 if c==3 else 5)
                word(0x26bac,11+c)
                word(0x6b400,0x5c920000+c*0x100000)
                word(0x2afa4,0)
                word(0x28034,4);word(0x26bc8,1)
                if kind=='context_changed': word(0x4af4,0x28004)
                result=0x80000007
            elif name=='menu_add':
                if cstring(a)!='Debug' or c!=1: raise RuntimeError('Unexpected diagnostic menu registration')
            elif name=='NotifyBox': notifications.append(cstring(b))
            elif name=='snprintf':
                if cstring(c)!='ML/LOGS/EVF%04u.BIN': raise RuntimeError('Unexpected format')
                text=f'ML/LOGS/EVF{d:04d}.BIN'.encode()
                uc.mem_write(a,(text+bytes([0]))[:b]); result=len(text)
            elif name=='FIO_GetFileSize':
                target=path(a)
                if target.exists(): word(b,target.stat().st_size); result=0
                else: result=1
            elif name=='is_dir': result=0
            elif name=='FIO_CreateFile':
                target=path(a)
                if kind=='create_error': result=0
                else:
                    f=target.open('xb'); handle=next_handle[0]; next_handle[0]+=2
                    files[handle]=f; names.append(target.name); result=handle
            elif name=='FIO_WriteFile':
                if uc.reg_read(UC_ARM_REG_CPSR)&0x80: raise RuntimeError('File IO with IRQs masked')
                take=min(c,13)
                if fail_write[0]: take=min(take,max(0,17-written[0]))
                if take:
                    files[a].write(bytes(uc.mem_read(b,take))); written[0]+=take
                result=take
            elif name=='FIO_CloseFile': files.pop(a).close()
            elif name=='memcpy':
                if any(lo<=a<hi for lo,hi in protected):
                    raise RuntimeError('Diagnostic copied into monitored Canon RAM')
                uc.mem_write(a,bytes(uc.mem_read(b,c))); result=a
            uc.reg_write(UC_ARM_REG_R0,result&0xffffffff)
            uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
        except Exception as exc:
            failures.append(str(exc)); uc.emu_stop()
    uc.hook_add(UC_HOOK_CODE,service)
    def native_write(uc,access,address,size,value,data):
        if any(address<hi and address+size>lo for lo,hi in protected):
            failures.append('Diagnostic wrote monitored Canon RAM'); uc.emu_stop()
    uc.hook_add(UC_HOOK_MEM_WRITE,native_write)
    def context_read(uc,access,address,size,value,data):
        context_reads.append((address,size))
    uc.hook_add(UC_HOOK_MEM_READ,context_read,begin=0x28000,end=0x28fff)

    def call(name,*args):
        sent[0]=False
        uc.reg_write(UC_ARM_REG_SP,0x40f000)
        uc.reg_write(UC_ARM_REG_LR,sentinel|1)
        for reg,value in zip(registers,args): uc.reg_write(reg,value)
        for index,value in enumerate(args[4:]): word(0x40f000+4*index,value)
        try:
            uc.emu_start(symbols[name]|1,0xffffffff,count=2000000,timeout=5000000)
        except Exception as exc:
            raise RuntimeError(f'{kind}/{name}: PC={uc.reg_read(UC_ARM_REG_PC):#x}, '
                               f'CPSR={uc.reg_read(UC_ARM_REG_CPSR):#x}, services={service_calls[-8:]}') from exc
        if failures or not sent[0] or uc.reg_read(UC_ARM_REG_SP)!=0x40f000:
            raise RuntimeError(f'{kind}/{name}: linked callback failed: {failures}')
        return uc.reg_read(UC_ARM_REG_R0)

    try:
        call('trace_menu_init',0)
        if service_calls!=['menu_add']:
            raise RuntimeError('Menu initialization performed work beyond registration')
        word(0x26b94,0x27000)
        word(symbols['StateTransition'],0x510001)
        call('trace_save',0,0)
        if 'FIO_CreateFile' in service_calls: raise RuntimeError('Saving an off journal created a file')
        call('trace_start',0,0)
        call('trace_save',0,0)
        if 'FIO_CreateFile' in service_calls: raise RuntimeError('Saving an active journal created a file')
        for event in (3,4,5):
            word(0x26bac,10+event);word(0x26bec,0x5c62c000)
            word(0x6b3f8,0x5c720000);word(0x6b400,0x5c820000);word(0x6b404,0x5c62c000)
            word(0x6b410,29);word(0x6b414,1600);word(0x6b418,1062)
            word(0x2af7c,raw_enabled);word(0x2af80,raw_enabled);word(0x2afa4,17 if raw_enabled else 0)
            word(0x4af4,0x28004 if kind=='context_mismatch' else handler_context)
            word(0x2800c,0x27004 if kind=='context_bad_link' else 0x27000)
            word(0x28034,1);word(0x28050,1);word(0x28054,0);word(0x28058,1)
            word(0x26bc8,0);word(0x2725c,5)
            word(0x27000+28,5)
            hook_order.clear()
            result=call('stateobj_lv_spy',0x27000,handler_context,event,0x2222,0x3333)
            if result!=0x80000007 or hook_order!=['before','original','after']:
                raise RuntimeError('Patched hook changed original result or observer placement')
        call('trace_cancel',0,0)
        call('trace_save',0,0)
        if kind=='create_error':
            if names or notifications[-1]!='Event log save failed': raise RuntimeError('Create error reported success')
            return {'case':kind,'passed':True,'files_created':0}
        if kind=='partial_then_retry':
            first=directory/names[-1]
            if first.stat().st_size!=17 or notifications[-1]!='Event log save failed':
                raise RuntimeError('Partial save was accepted')
            try: inspect_trace(first.read_bytes())
            except ValueError: pass
            else: raise RuntimeError('Partial journal parsed as complete')
            fail_write[0]=False; written[0]=0
            call('trace_save',0,0)
        last=directory/names[-1]
        parsed=inspect_trace(last.read_bytes())
        if ([r['event'] for r in parsed['records']]!=[3,4,5] or parsed['stop_reason']!='manual'
                or canon_calls!=[3,4,5] or any(r['transition_result']!='0x80000007' for r in parsed['records'])
                or [r['new_state'] for r in parsed['records']]!=[6,5,5]):
            raise RuntimeError('Linked UI export changed recorded event order')
        if any(r['before']['raw_enabled']!=raw_enabled or
               r['after']['raw_enabled']!=raw_enabled or
               r['before']['requested_tag']!=(17 if raw_enabled else 0) or
               r['after']['requested_tag']!=0 for r in parsed['records']):
            raise RuntimeError('Linked export lost RAW enable/restriction context')
        if 'does not establish a completed sensor frame' not in summarize_trace(parsed):
            raise RuntimeError('Plain-language report omitted the ownership limit')
        expected_check={'context_unmapped':'unsupported_address','context_null':'unavailable',
                        'context_unaligned':'unsupported_address','global_as_context':'unsupported_address',
                        'context_bad_link':'state_object_mismatch','context_mismatch':'different_publication'}.get(kind,'matched')
        for record in parsed['records']:
            for phase in ('before','after'):
                sample=record[phase]
                check='different_publication' if kind=='context_changed' and phase=='after' else expected_check
                if (sample['handler_context']!=hex(handler_context) or sample['context_check']!=check
                        or sample['global_parameter_state']!=(0 if phase=='before' else 1)):
                    raise RuntimeError('Linked hook lost context identity/global-state observation')
                if check=='matched':
                    if (sample['context_switch_state']!=(1 if phase=='before' else 4)
                            or sample['context_pool23']!=1 or sample['context_alternate']!=0):
                        raise RuntimeError('Linked hook lost qualified context fields')
                elif sample['context_switch_state'] is not None:
                    raise RuntimeError('Unqualified context reported readable state')
        one=[(0x28000+offset,4) for offset in (12,52,80,84,88)]
        expected_reads=(one*3 if kind=='context_changed' else [(0x2800c,4)]*6 if kind=='context_bad_link'
                        else one*6 if expected_check=='matched' else [])
        if context_reads!=expected_reads:
            raise RuntimeError('Linked observer dereferenced rejected context or read extra fields')
        if any(last.read_bytes()[28+3*196:]): raise RuntimeError('Unused export entries were not zero')
        if notifications[-1]!='Saved %s': raise RuntimeError('Successful export was not acknowledged')
        if kind=='preserve_existing':
            if names!=['EVF0002.BIN'] or (directory/'EVF0000.BIN').read_bytes()!=b'' or (directory/'EVF0001.BIN').read_bytes()!=b'previous-log':
                raise RuntimeError('Existing log was overwritten')
        return {'case':kind,'passed':True,'saved_events':[3,4,5],'export_bytes':last.stat().st_size,
                'file_names':names,'partial_prefix_kept':kind=='partial_then_retry',
                'completed_sensor_frame_inferred':False,'raw_enable_flag_observed':raw_enabled,
                'context_check_before':expected_check,'qualified_context_reads':len(context_reads),
                'native_monitored_canon_ram_writes':0}
    finally:
        for f in files.values(): f.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--elf',required=True,type=Path)
    parser.add_argument('--toolchain',required=True,type=Path)
    parser.add_argument('--output-root',required=True,type=Path)
    args=parser.parse_args()
    nm=args.toolchain.resolve()/'arm-none-eabi-nm.exe'
    symbols={}
    for line in subprocess.check_output([str(nm),str(args.elf)],text=True).splitlines():
        parts=line.split()
        if len(parts)==3: symbols[parts[2]]=int(parts[0],16)
    root=args.output_root.resolve(); root.mkdir(parents=True,exist_ok=True)
    output=Path(tempfile.mkdtemp(prefix='trace-flow-',dir=root))
    if output.resolve().parent!=root: raise RuntimeError('Unexpected test output directory')
    cases=[run_case(args.elf.resolve(),symbols,output,kind) for kind in
           ('preserve_existing','partial_then_retry','create_error','context_unmapped','context_null',
            'context_unaligned','global_as_context','context_bad_link','context_mismatch','context_changed')]
    report={'passed':True,'linked_core_sha256':hashlib.sha256(args.elf.read_bytes()).hexdigest(),
            'cases':cases,'linked_core_callbacks_executed':True,
            'patched_hook_arguments_return_and_pair_order_verified':True,
            'original_transition_is_a_test_double':True,'menu_init_only_registered_entries':True,
            'host_services_are_explicit_test_doubles':True,'pc_files_written':True,
            'camera_fio_or_gui_validated':False,'camera_boot_or_sensor_emulated':False,
            'scalar_cpu_model':'Cortex-A9 for linked callbacks; not a DIGIC camera emulator'}
    (output/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report,indent=2))

if __name__=='__main__': main()
