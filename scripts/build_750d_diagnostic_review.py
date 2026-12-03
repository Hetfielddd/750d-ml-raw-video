# SPDX-License-Identifier: GPL-2.0-or-later
"""Recompile private non-QEMU control/diagnostic core ELFs for source review.

No loader, autoexec, installer, card access or camera execution. This is not a
camera-ready package. Reuses only baseline toolchain libraries, never core .o files.
"""
import argparse
import difflib
from datetime import date
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import struct

PINNED='142472e95054d73640f50789ac0fd66325499d82'
FORBIDDEN={'CONFIG_QEMU','CONFIG_RAW_LIVEVIEW','CONFIG_EVF_STATE_SYNC','CONFIG_MODULES',
           'CONFIG_TCC','CONFIG_AUTOBACKUP_ROM','CONFIG_DUMPER_BOOTFLAG'}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream-source',required=True,type=Path)
    parser.add_argument('--build-dir',required=True,type=Path)
    parser.add_argument('--make',required=True,type=Path)
    parser.add_argument('--tools-dir',required=True,type=Path)
    parser.add_argument('--toolchain',required=True,type=Path)
    parser.add_argument('--hook-source',required=True,type=Path)
    parser.add_argument('--build-date',default='2026-12-04')
    parser.add_argument('--main-record',type=Path,help='Optional identified record for the native firmware-signature check')
    args=parser.parse_args()
    if date.fromisoformat(args.build_date).isoformat()!=args.build_date:
        raise ValueError('Use an ISO build date')
    main_data=None
    if args.main_record:
        from decrypt_750d_fir import MAIN_SHA256
        main_data=args.main_record.read_bytes()
        if len(main_data)!=0xcfb688 or hashlib.sha256(main_data).hexdigest()!=MAIN_SHA256:
            raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    root=Path(__file__).resolve().parent.parent
    upstream=args.upstream_source.resolve(); build=args.build_dir.resolve()
    if build==root or build.is_relative_to(upstream):
        raise ValueError('Use a separate private build directory outside upstream sources')
    revision=subprocess.check_output(['git','-C',str(upstream),'rev-parse','HEAD'],text=True).strip()
    if revision!=PINNED: raise RuntimeError('Expected pinned upstream source')
    subprocess.run(['git','-C',str(upstream),'diff','--exit-code','HEAD','--'],check=True,capture_output=True)
    platform=upstream/'platform/750D.110'
    build.mkdir(parents=True,exist_ok=True)
    tools=args.tools_dir.resolve(); toolchain=args.toolchain.resolve()
    env=os.environ.copy()
    env['PATH']=os.pathsep.join([str(tools),str(toolchain),sys.base_prefix,env.get('PATH','')])
    env['PYTHONHOME']=sys.base_prefix
    # No prerequisites or real build recipes: GNU recursive make recipes may
    # execute even under -n. Only print evaluated native flags and link inputs.
    wrapper=build/'review-plan.mk'
    wrapper.write_text('include Makefile\n.PHONY: review_print_plan\nreview_print_plan:\n'
        '\t$(info REVIEW_CC $(CC) $(CFLAGS) -c -o build-pc-full/version.o build-pc-full/version.c)\n'
        '\t$(info REVIEW_AS $(CC) $(AFLAGS) -I../../include/)\n'
        '\t$(info REVIEW_LD $(LD) -o build-pc-full/magiclantern -N $(LFLAGS) -T $(ML_LD_SCRIPT) $(ML_ENTRY_OBJ) $(filter-out $(ML_ENTRY_OBJ),$(ML_OBJS)) $(ML_LIBC) -Map=build-pc-full/location.map)\n'
        '\t@:\n',encoding='utf-8')
    command=[str(args.make.resolve()),'-f',str(wrapper),
             'SHELL='+str(tools/'sh.exe').replace('\\','/'),
             'ARM_BINPATH='+str(toolchain).replace('\\','/'),'PYTHON=python','PYTHON3=python',
             'CONFIG_QEMU=n','CONFIG_MODULES=n','CONFIG_TCC=n','FATAL_WARNINGS=y',
             'BUILD_DIR=build-pc-full','BUILD_DATE='+args.build_date,
             'INCLUDE_ARGS=-I. -Iinclude -Ibuild-pc-full -I../../src','review_print_plan']
    plan=subprocess.check_output(command,cwd=platform,env=env,text=True)
    (build/'native-plan.txt').write_text(plan,encoding='utf-8')
    rows={}
    for line in plan.splitlines():
        for tag in ('REVIEW_CC','REVIEW_AS','REVIEW_LD'):
            if line.startswith(tag+' '): rows[tag]=shlex.split(line[len(tag)+1:])
    if set(rows)!={'REVIEW_CC','REVIEW_AS','REVIEW_LD'}:
        raise RuntimeError('Incomplete upstream print-only build plan')
    compiler=[]
    cc=rows['REVIEW_CC'];i=1
    while i<len(cc):
        value=cc[i]
        if value in ('-c','-o'):
            if value=='-o': i+=1
        elif value.startswith('-Wp,') or value.endswith('.c'): pass
        else: compiler.append(value)
        i+=1
    if any(flag in compiler for flag in ('-DCONFIG_QEMU','-DCONFIG_MODULES','-DCONFIG_TCC')):
        raise RuntimeError('Unexpected emulation/module flag in native print plan')
    if not {'-DCONFIG_750D=1','-DCONFIG_750D_110=1','-Werror'}<=set(compiler):
        raise RuntimeError('Wrong target or missing fatal warnings')
    profile=build/'review-profile.h'
    profile.write_text('#include "config-defines.h"\n'
                       '#undef CONFIG_AUTOBACKUP_ROM\n',encoding='utf-8')
    common=[*compiler,'-I.','-Iinclude','-I'+str(build),'-I'+str(root/'experimental'),
            '-include',str(profile)]
    gcc=toolchain/'arm-none-eabi-gcc.exe';linker=toolchain/'arm-none-eabi-ld.exe'
    macro_text=subprocess.check_output([str(gcc),*common,'-dM','-E','-x','c','-'],
                                       cwd=platform,input='',text=True)
    macros={line.split()[1] for line in macro_text.splitlines() if line.startswith('#define ')}
    if macros&FORBIDDEN: raise RuntimeError('Unexpected enabled diagnostic feature: '+str(macros&FORBIDDEN))
    if 'CONFIG_STATE_OBJECT_HOOKS' not in macros: raise RuntimeError('Missing state-object hooks')
    if 'CONFIG_CONFIG_FILE' not in macros: raise RuntimeError('Saved-config support unexpectedly changed')
    original=(upstream/'src/state-object.c').read_text(encoding='utf-8')
    staged=args.hook_source.resolve().read_text(encoding='utf-8')
    patch=''.join(difflib.unified_diff(original.splitlines(True),staged.splitlines(True),
                    fromfile='a/src/state-object.c',tofile='b/src/state-object.c',n=0))
    if patch!=(root/'experimental/750d_event_trace_hook.patch').read_text(encoding='utf-8'):
        raise RuntimeError('Staged hook does not match the reviewed patch')
    staged_path=build/'state-object-trace.c';staged_path.write_text(staged,encoding='utf-8')
    raw_source=(upstream/'src/raw.c').read_text(encoding='utf-8')
    raw_modified=raw_source
    for indent in ('        ','                '):
        needle='\n'+indent+'module_exec_cbr(CBR_RAW_INFO_UPDATE);\n'
        if raw_modified.count(needle)!=1: raise RuntimeError('Raw callback call site changed')
        raw_modified=raw_modified.replace(needle,'\n#ifdef CONFIG_MODULES\n'+needle[1:]+'#endif\n',1)
    # The first callback is the sole body of if(ans); put the guard around
    # that conditional too so disabling modules does not swallow unlock.
    raw_modified=raw_modified.replace('    if (ans)\n#ifdef CONFIG_MODULES\n',
                                      '#ifdef CONFIG_MODULES\n    if (ans)\n',1)
    raw_patch=''.join(difflib.unified_diff(raw_source.splitlines(True),raw_modified.splitlines(True),
                        fromfile='a/src/raw.c',tofile='b/src/raw.c',n=0))
    if raw_patch!=(root/'experimental/750d_no_modules.patch').read_text(encoding='utf-8'):
        raise RuntimeError('Private module-callback guard patch changed')
    raw_path=build/'raw-without-modules.c';raw_path.write_text(raw_modified,encoding='utf-8')
    version=build/'version.c'
    version.write_text('const char build_version[]='+json.dumps(args.build_date+'.750D.110-review')+';\n'
        'const char build_id[]="Private diagnostic source review; upstream '+PINNED+'";\n'
        'const char build_date[]='+json.dumps(args.build_date)+';\n'
        'const char build_user[]="local-source-review";\n',encoding='utf-8')
    # These names are forced by the generic module-export link flags but are
    # absent from the baseline's selected libraries. With modules disabled,
    # omit only those force requests. Any real code reference must still link.
    omitted_forces={'localeconv','memchr','strerror','strpbrk','strspn','strtof'}
    old_ld=rows['REVIEW_LD'][1:]
    ld=[];omitted=[];i=0
    while i<len(old_ld):
        if old_ld[i]=='-u' and old_ld[i+1] in omitted_forces:
            omitted.append(old_ld[i+1]);i+=2
        else: ld.append(old_ld[i]);i+=1
    if set(omitted)!=omitted_forces: raise RuntimeError('Module-only force requests changed')
    object_names=[s for s in ld if s.endswith('.o')]
    replacements={};compiled=[]
    for obj in object_names:
        name=Path(obj).name
        if name in compiled: raise RuntimeError('Duplicate object filename')
        source=version if name=='version.o' else next((p for p in (
            platform/(name[:-2]+'.c'),upstream/'src'/(name[:-2]+'.c'),
            platform/(name[:-2]+'.S'),upstream/'src'/(name[:-2]+'.S')) if p.is_file()),None)
        if source is None: raise RuntimeError('Unreviewed source object '+obj)
        if name=='raw.o': source=raw_path
        target=build/name
        flags=rows['REVIEW_AS'][1:] if source.suffix=='.S' else common
        subprocess.run([str(gcc),*flags,'-c',str(source),'-o',str(target)],cwd=platform,env=env,check=True)
        replacements[obj]=str(target);compiled.append(name)
    # Verify the private guard still compiles with modules enabled; only the
    # module-disabled object is used in the native review cores.
    enabled_raw=build/'raw-module-guard-on.o'
    subprocess.run([str(gcc),*common,'-DCONFIG_MODULES','-c',str(raw_path),'-o',str(enabled_raw)],
                   cwd=platform,env=env,check=True)
    # Preprocess a new native-profile linker script; never reuse the QEMU one.
    linker_text=subprocess.check_output([str(gcc),*common,'-E',str(upstream/'src/magiclantern.lds.S')],
                                        cwd=platform,env=env,text=True)
    lds=build/'magiclantern-native.lds'
    lds.write_text('\n'.join(line for line in linker_text.splitlines() if not line.startswith('#'))+'\n',encoding='utf-8')
    observer=[]
    for source in (staged_path,root/'experimental/750d_event_trace.c',
                   root/'experimental/750d_event_trace_adapter.c',root/'experimental/750d_event_trace_menu.c'):
        target=build/(source.stem+'.o')
        subprocess.run([str(gcc),*common,'-DCONFIG_750D_CAPTURE_TRACE','-DCONFIG_750D_FW_110_TRACE_RESEARCH',
                        '-c',str(source),'-o',str(target)],cwd=platform,env=env,check=True)
        observer.append(str(target))
    library_hashes={}
    for item in ld:
        if item.endswith('.a'):
            path=(platform/item).resolve()
            library_hashes[path.name]=hashlib.sha256(path.read_bytes()).hexdigest()
    outputs={}
    for kind in ('control','diagnostic'):
        output=build/('750d-native-'+kind+'.elf')
        link=[];i=0
        while i<len(ld):
            value=ld[i]
            if value=='-o': link+=['-o',str(output)];i+=1
            elif value=='-T': link+=['-T',str(lds)];i+=1
            elif value.startswith('-Map='): link.append('-Map='+str(build/(kind+'.map')))
            elif value in replacements:
                link+=observer if kind=='diagnostic' and Path(value).name=='state-object.o' else [replacements[value]]
            else: link.append(value)
            i+=1
        subprocess.run([str(linker),*link],cwd=platform,env=env,check=True)
        outputs[kind]=output
    nm=toolchain/'arm-none-eabi-nm.exe'
    def symbols(path,options=()):
        return subprocess.check_output([str(nm),*options,str(path)],text=True).splitlines()
    if (not any(line.split()[-1]=='module_exec_cbr' for line in symbols(enabled_raw,('-u',)))
            or any(line.split()[-1]=='module_exec_cbr' for line in symbols(build/'raw.o',('-u',)))):
        raise RuntimeError('Module callback guard did not preserve its on/off behavior')
    undefined={kind:sorted(line.split()[-1] for line in symbols(p,('-u',))) for kind,p in outputs.items()}
    expected_undefined=[]
    if undefined['control']!=undefined['diagnostic'] or undefined['control']!=expected_undefined:
        raise RuntimeError('Unexpected unresolved core symbols: '+str(undefined))
    defined={line.split()[-1] for line in symbols(outputs['diagnostic']) if len(line.split())==3}
    if not {'ml750d_trace_before','ml750d_trace_after','ml750d_trace_export','task_create_trace_menu_init'}<=defined:
        raise RuntimeError('Diagnostic core did not retain observer/control/menu')
    layout={}
    for kind,path in outputs.items():
        values={line.split()[2]:int(line.split()[0],16) for line in symbols(path) if len(line.split())==3}
        start,end=values['_text_start'],values['_bss_end']
        if start!=0x1cc400 or end<=start: raise RuntimeError('Unexpected native core memory layout')
        layout[kind]={'start':hex(start),'bss_end':hex(end),'reserved_span_bytes':end-start}
    # Compile the actual upstream signature routine/constants into a small
    # scalar test. Original firmware bytes are read-only data, never executed.
    signature_report={'checked':False}
    if main_data is not None:
        from test_raw14_arm import execute
        source=build/'signature-check.c'
        source.write_text('#include <stdint.h>\n#include "fw-signature.h"\n'
            'volatile uint32_t expected_match, signature_value;\n'
            'const uint32_t signature_expected=CURRENT_CAMERA_SIGNATURE;\n'
            'const uint32_t signature_start=SIG_START, signature_words=SIG_LEN;\n'
            'int test_run(void) { signature_value=compute_signature((void*)SIG_START,SIG_LEN);\n'
            'return ((signature_value==CURRENT_CAMERA_SIGNATURE)!=(expected_match!=0)); }\n',encoding='utf-8')
        elf=build/'signature-check.elf'
        subprocess.run([str(gcc),*common,'-Wl,-e,test_run','-Wl,-Ttext=0x10000','-Wl,-Tdata=0x20000',
                        str(source),'-o',str(elf)],cwd=platform,env=env,check=True)
        addresses={line.split()[2]:int(line.split()[0],16) for line in symbols(elf) if len(line.split())==3}
        class SignatureMemory:
            def __init__(self,changed): self.changed=changed
            def attach(self,uc,syms):
                from unicorn import UC_PROT_READ
                prefix=bytearray(main_data[:0x40000])
                if self.changed: prefix[0]^=1
                uc.mem_map(0xfe0a0000,0x40000,UC_PROT_READ)
                uc.mem_write(0xfe0a0000,bytes(prefix))
                uc.mem_write(syms['expected_match'],struct.pack('<I',not self.changed))
                self.uc=uc
        positive=SignatureMemory(False)
        execute(elf,'signature-check',symbols=addresses,io_bridge=positive)
        execute(elf,'signature-check-negative',symbols=addresses,io_bridge=SignatureMemory(True))
        def scalar(name): return struct.unpack('<I',positive.uc.mem_read(addresses[name],4))[0]
        if scalar('signature_start')!=0xfe0a0000 or scalar('signature_words')!=0x10000:
            raise RuntimeError('Firmware-signature target/range changed')
        firmware_user_start=struct.unpack_from('<I',main_data,0xfe0cd078-0xfe0a0000)[0]
        if firmware_user_start!=0x1cc400: raise RuntimeError('Firmware user-memory start differs from native link address')
        signature_report={'checked':True,'main_code_sha256':hashlib.sha256(main_data).hexdigest(),
            'source_start':hex(scalar('signature_start')),'source_words':scalar('signature_words'),
            'source_bytes':scalar('signature_words')*4,'computed':hex(scalar('signature_value')),
            'expected':hex(scalar('signature_expected')),'changed_word_mismatch_test_passed':True,
            'firmware_user_memory_start':hex(firmware_user_start),'core_start_matches_firmware_record':True,
            'original_header_scalar_check_executed':True,'loader_or_firmware_code_executed':False}
    sizes={}
    for kind,path in outputs.items():
        line=subprocess.check_output([str(toolchain/'arm-none-eabi-size.exe'),str(path)],text=True).splitlines()[1]
        sizes[kind]=dict(zip(('text','data','bss','total'),map(int,line.split()[:4])))
    subprocess.run(['git','-C',str(upstream),'diff','--exit-code','HEAD','--'],check=True,capture_output=True)
    report={'passed':True,'pinned_revision':revision,'non_qemu_core_recompiled':True,
            'recompiled_upstream_objects':len(compiled),'reused_core_objects':0,
            'disabled_macros':sorted(FORBIDDEN),'state_object_hooks_enabled':True,
            'libraries_sha256':library_hashes,'undefined_symbols':expected_undefined,
            'omitted_module_only_force_requests':sorted(omitted_forces),
            'new_unresolved_symbols':[],'sizes_bytes':sizes,
            'core_memory_layout':layout,
            'private_module_callback_calls_guarded':2,'saved_config_support_retained':True,'fatal_warnings_retained':True,
            'module_callback_guard_on_off_verified':True,
            'firmware_signature':signature_report,
            'core_sha256':{kind:hashlib.sha256(p.read_bytes()).hexdigest() for kind,p in outputs.items()},
            'upstream_tracked_sources_modified':False,'loader_or_install_package_built':False,
            'camera_or_sd_accessed':False,'camera_boot_or_raw_frame_validated':False}
    (build/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report,indent=2))


if __name__=='__main__': main()
