# SPDX-License-Identifier: GPL-2.0-or-later
"""Compile and execute trace collector/adapter with artificial primary RAM only."""
import argparse
import json
import difflib
from pathlib import Path
import subprocess
from test_raw14_arm import execute

class PrimaryRAM:
    def attach(self, emulator, symbols):
        from unicorn import UC_PROT_READ, UC_PROT_WRITE
        from unicorn import UC_HOOK_MEM_READ
        self.reads = []
        self.emulator = emulator
        from unicorn.arm_const import UC_ARM_REG_CPSR
        emulator.reg_write(UC_ARM_REG_CPSR,0x13)
        emulator.mem_map(0x4000,4096,UC_PROT_READ | UC_PROT_WRITE)
        emulator.mem_map(0x6b000, 4096, UC_PROT_READ | UC_PROT_WRITE)
        allowed = {0x26bac,0x26bec,0x6b3f8,0x6b400,0x6b404,0x6b410,0x6b414,0x6b418,0x2af7c,0x2af80,0x2afa4}
        def read(uc, access, address, size, value, data):
            if address in allowed:
                self.reads.append(address)
        emulator.hook_add(UC_HOOK_MEM_READ,read)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--toolchain', required=True, type=Path)
    parser.add_argument('--build-dir', required=True, type=Path)
    parser.add_argument('--upstream-source', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    build = args.build_dir.resolve()
    build.mkdir(parents=True, exist_ok=True)
    gcc = args.toolchain.resolve() / 'arm-none-eabi-gcc.exe'
    flags = ['-std=c99','-Wall','-Wextra','-Werror','-Os','-ffreestanding','-fno-builtin',
             '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mcpu=cortex-r4','-mthumb',
             '-nostdlib','-Wl,-e,test_run','-Wl,-Ttext=0x10000','-Wl,-Tdata=0x20000']
    adapter = root / 'experimental/750d_event_trace_adapter.c'
    refused = subprocess.run([str(gcc),'-mcpu=cortex-r4','-mthumb','-c',str(adapter),
                              '-o',str(build/'unguarded.o')],capture_output=True,text=True)
    if refused.returncode == 0 or 'explicitly reviewed' not in refused.stderr:
        raise RuntimeError('Adapter accepted an unguarded target')
    results = {}
    for suite in ('core','adapter'):
        test = 'test_750d_event_trace' + ('_adapter' if suite == 'adapter' else '') + '.c'
        sources = [root/'experimental/750d_event_trace.c', root/'experimental'/test]
        extra = []
        if suite == 'adapter':
            sources.append(adapter)
            extra = ['-DCONFIG_750D','-DCONFIG_750D_FW_110_TRACE_RESEARCH']
        elf = build/(suite+'.elf')
        subprocess.run([str(gcc),*flags,*extra,*map(str,sources),'-lgcc','-o',str(elf)],check=True)
        bridge = PrimaryRAM() if suite=='adapter' else None
        symbols = {}
        if bridge:
            nm = gcc.with_name('arm-none-eabi-nm.exe')
            for line in subprocess.check_output([str(nm),str(elf)],text=True).splitlines():
                parts = line.split()
                if len(parts)==3 and parts[2] in ('trace','trace_test_export'):
                    symbols[parts[2]]=int(parts[0],16)
        results[suite] = execute(elf,test,symbols=symbols,io_bridge=bridge)
        if bridge:
            snapshot = [0x26bac,0x26bec,0x6b3f8,0x6b400,0x6b404,0x6b410,0x6b414,0x6b418,0x2af7c,0x2af80,0x2afa4,0x26bac]
            if bridge.reads != snapshot * 2 + [0x26bec,0x6b414]:
                raise RuntimeError('Unexpected primary-RAM sample reads, including disabled/filter controls')
            results[suite]['exact_two_snapshot_read_sequences_verified'] = True
            from inspect_750d_trace import inspect_trace
            output = bytes(bridge.emulator.mem_read(symbols['trace'],7452))
            parsed = inspect_trace(output)
            if (parsed['record_count'] != 1 or parsed['records'][0]['event'] != 4
                    or parsed['records'][0]['transition_result'] != '0x80000007'
                    or parsed['records'][0]['before']['config_112'] != '0xb'
                    or parsed['records'][0]['after']['config_112'] != '0x15'):
                raise RuntimeError('Independent parsing of actual ARM trace output failed')
            for broken in (output[:-1],output[:8]+bytes(4)+output[12:],
                           output[:20]+bytes([1,0,0,0])+output[24:]):
                try:
                    inspect_trace(broken)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('Parser accepted an invalid or active trace')
            (build/'synthetic-primary-trace.bin').write_bytes(output)
            exported = bytes(bridge.emulator.mem_read(symbols['trace_test_export'],7452))
            if inspect_trace(exported) != parsed or any(exported[144:]):
                raise RuntimeError('Actual ARM export changed committed records or leaked unused entries')
            (build/'synthetic-exported-trace.bin').write_bytes(exported)
            results[suite]['partial_error_reentry_export_and_irq_guards_verified'] = True
            import struct
            v2=list(struct.unpack_from('<29I',exported,28))
            legacy_record=v2[:5]+v2[5:14]+v2[17:26]
            legacy=struct.pack('<7I',1,3,1,1,1,0,1)+struct.pack('<23I',*legacy_record)+bytes(63*92)
            old=inspect_trace(legacy)
            if old['records'][0]['before']['config_112']!='0xb' or 'raw_enabled' in old['records'][0]['before']:
                raise RuntimeError('Legacy version-1 trace compatibility failed')
            results[suite]['legacy_v1_and_raw_context_v2_parsed'] = True
            results[suite]['arm_output_parsed_and_invalid_traces_rejected'] = True
    if args.upstream_source:
        upstream = args.upstream_source.resolve()
        revision = subprocess.check_output(['git','-C',str(upstream),'rev-parse','HEAD'],text=True).strip()
        if revision != '142472e95054d73640f50789ac0fd66325499d82':
            raise RuntimeError('Unexpected upstream revision for integration patch')
        patch = root/'experimental/750d_event_trace_hook.patch'
        subprocess.run(['git','-C',str(upstream),'apply','--check','--unidiff-zero',str(patch)],check=True)
        source = (upstream/'src/state-object.c').read_text(encoding='utf-8')
        modified = source.replace('#include "module.h"',
            '#include "module.h"\n#ifdef CONFIG_750D_CAPTURE_TRACE\n#include "750d_event_trace.h"\n#endif',1)
        needle = '    int ans = StateTransition(self, x, input, z, t);\n\n#ifdef CONFIG_550D'
        replacement = '''#ifdef CONFIG_750D_CAPTURE_TRACE
#if !defined(CONFIG_750D) || !defined(EVF_STATE)
#error "Capture trace hook requires the reviewed 750D EVF platform"
#endif
    uint32_t trace_token = self == EVF_STATE ? ml750d_trace_before(input, old_state) : 0;
#endif
    int ans = StateTransition(self, x, input, z, t);
#ifdef CONFIG_750D_CAPTURE_TRACE
    if (trace_token) ml750d_trace_after(trace_token, self->current_state, (uint32_t)ans);
#endif

#ifdef CONFIG_550D'''
        if source.count(needle) != 1:
            raise RuntimeError('Integration patch no longer matches one primary hook')
        modified = modified.replace(needle,replacement,1)
        expected = ''.join(difflib.unified_diff(source.splitlines(True),modified.splitlines(True),
                                               fromfile='a/src/state-object.c',tofile='b/src/state-object.c',n=0))
        if patch.read_text(encoding='utf-8') != expected:
            raise RuntimeError('Committed hook patch differs from compile check')
        staged = build/'state-object-trace.c'
        staged.write_text(modified,encoding='utf-8')
        platform = upstream/'platform/750D.110'
        includes = [platform,platform/'include',platform/'build-pc-full',upstream/'src',root/'experimental']
        compile_flags = ['-std=gnu99','-Os','-mcpu=cortex-r4','-mthumb','-mlong-calls','-ffreestanding',
                         '-DCONFIG_750D','-DCONFIG_QEMU']
        nm = gcc.with_name('arm-none-eabi-nm.exe')
        for enabled in (False,True):
            obj = build/('state-object-trace-on.o' if enabled else 'state-object-trace-off.o')
            extra = ['-DCONFIG_750D_CAPTURE_TRACE'] if enabled else []
            subprocess.run([str(gcc),*compile_flags,*extra,*['-I'+str(i) for i in includes],
                            '-c',str(staged),'-o',str(obj)],check=True)
            symbols = subprocess.check_output([str(nm),'-u',str(obj)],text=True)
            calls = {line.split()[-1] for line in symbols.splitlines() if 'ml750d_trace_' in line}
            if calls != ({'ml750d_trace_before','ml750d_trace_after'} if enabled else set()):
                raise RuntimeError('Trace feature guard/reference mismatch')
        results['upstream_hook'] = {'patch_applies':True,'on_and_off_objects_compiled':True,
                                   'default_off_has_no_trace_references':True,
                                   'upstream_source_modified':False,'pinned_revision':revision}
    print(json.dumps({'passed':True,'suites':results,'unguarded_adapter_rejected':True,
                      'camera_image_built_or_run':False,'wire_version':2,'wire_bytes':7452},indent=2))

if __name__ == '__main__':
    main()
