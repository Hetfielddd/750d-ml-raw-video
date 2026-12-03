# SPDX-License-Identifier: GPL-2.0-or-later
"""Relink a private diagnostic core from an existing pinned QEMU-configured build.

Uses a print-only make target or supplied plan. It never executes captured
plan text as shell commands, changes upstream
sources, creates autoexec.bin, installs a loader or accesses a camera/SD card.
"""
import argparse
import hashlib
import json
import os
import sys
import difflib
from pathlib import Path
import shlex
import subprocess

PINNED='142472e95054d73640f50789ac0fd66325499d82'

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream-source',required=True,type=Path)
    parser.add_argument('--build-dir',required=True,type=Path)
    parser.add_argument('--link-plan',type=Path)
    parser.add_argument('--make',type=Path)
    parser.add_argument('--tools-dir',type=Path)
    parser.add_argument('--toolchain',type=Path)
    args=parser.parse_args()
    root=Path(__file__).resolve().parent.parent
    upstream=args.upstream_source.resolve()
    build=args.build_dir.resolve()
    build.mkdir(parents=True,exist_ok=True)
    platform=upstream/'platform/750D.110'
    revision=subprocess.check_output(['git','-C',str(upstream),'rev-parse','HEAD'],text=True).strip()
    if revision!=PINNED:
        raise RuntimeError('Expected pinned upstream revision')
    subprocess.run(['git','-C',str(upstream),'diff','--exit-code','--','src/state-object.c',
                    'platform/750D.110/internals.h'],check=True,capture_output=True)
    if args.link_plan:
        plan=args.link_plan.resolve()
    else:
        if not (args.make and args.tools_dir and args.toolchain):
            parser.error('Provide --link-plan or --make/--tools-dir/--toolchain')
        # A print-only target has no prerequisites or recursive build recipe.
        # Do not use make -n on the full core target: recursive recipes can run.
        wrapper=build/'trace-plan.mk'
        wrapper.write_text("include Makefile\n.PHONY: trace_print_plan\ntrace_print_plan:\n"
            "\t$(info $(CC) $(CFLAGS) $(CFLAGS_PLATFORM) -c -o build-pc-full/version.o build-pc-full/version.c)\n"
            "\t$(info $(LD) -o build-pc-full/magiclantern -N $(LFLAGS) -T $(ML_LD_SCRIPT) $(ML_ENTRY_OBJ) $(filter-out $(ML_ENTRY_OBJ),$(ML_OBJS)) $(ML_LIBC) -Map=build-pc-full/location.map)\n"
            "\t@:\n",encoding='utf-8')
        tools=args.tools_dir.resolve(); toolchain=args.toolchain.resolve()
        env=os.environ.copy()
        env['PATH']=os.pathsep.join([str(tools),str(toolchain),sys.base_prefix,env.get('PATH','')])
        env['PYTHONHOME']=sys.base_prefix
        command=[str(args.make.resolve()),'-f',str(wrapper),'SHELL='+str(tools/'sh.exe').replace('\\','/'),
                 'ARM_BINPATH='+str(toolchain).replace('\\','/'),'PYTHON=python','PYTHON3=python',
                 'CONFIG_QEMU=y','FATAL_WARNINGS=y','BUILD_DIR=build-pc-full',
                 'INCLUDE_ARGS=-I. -Iinclude -Ibuild-pc-full -I../../src','trace_print_plan']
        output=subprocess.check_output(command,cwd=platform,env=env,text=True)
        plan=build/'trace-link-plan.txt'
        plan.write_text(output,encoding='utf-8')
    lines=plan.read_text(encoding='utf-8-sig').splitlines()
    cc_lines=[shlex.split(s) for s in lines if 'arm-none-eabi-gcc ' in s and ' -c ' in s]
    ld_lines=[shlex.split(s) for s in lines if 'arm-none-eabi-ld ' in s and ' -o build-pc-full/magiclantern ' in s]
    if not cc_lines or len(ld_lines)!=1:
        raise RuntimeError('Expected a baseline compile/link plan for build-pc-full')
    cc=cc_lines[-1]
    gcc=Path(cc[0]).with_suffix('.exe')
    compiler=[]
    i=1
    while i<len(cc):
        value=cc[i]
        if value in ('-c','-o'):
            if value=='-o': i+=1
        elif value.startswith('-Wp,') or value.endswith('.c'):
            pass
        else: compiler.append(value)
        i+=1
    required=('-DCONFIG_QEMU','-DCONFIG_750D=1','-DCONFIG_750D_110=1')
    if any(flag not in compiler for flag in required):
        raise RuntimeError('Baseline compile flags do not identify the expected research build')
    if any('CONFIG_RAW_LIVEVIEW' in flag or 'CONFIG_EVF_STATE_SYNC' in flag for flag in compiler):
        raise RuntimeError('Unexpected RAW/VSYNC enablement in baseline flags')
    staged=build/'state-object-trace.c'
    if not staged.exists():
        raise RuntimeError('Run test_750d_trace_arm.py in this build directory first')
    original=(upstream/'src/state-object.c').read_text(encoding='utf-8')
    staged_source=staged.read_text(encoding='utf-8')
    expected_patch=''.join(difflib.unified_diff(original.splitlines(True),staged_source.splitlines(True),
                             fromfile='a/src/state-object.c',tofile='b/src/state-object.c',n=0))
    if expected_patch!=(root/'experimental/750d_event_trace_hook.patch').read_text(encoding='utf-8'):
        raise RuntimeError('Staged source does not match the reviewed integration patch')
    experimental=root/'experimental'
    common=[*compiler,'-I'+str(experimental),'-I'+str(platform/'build-pc-full'),
            '-DCONFIG_750D_CAPTURE_TRACE','-DCONFIG_750D_FW_110_TRACE_RESEARCH']
    macro_text=subprocess.check_output([str(gcc),*common,'-dM','-E','-x','c',
                                       '-include','config-defines.h','-'],input='',cwd=platform,text=True)
    macros={line.split()[1] for line in macro_text.splitlines() if line.startswith('#define ')}
    if ('CONFIG_750D_CAPTURE_TRACE' not in macros or 'CONFIG_RAW_LIVEVIEW' in macros
            or 'CONFIG_EVF_STATE_SYNC' in macros):
        raise RuntimeError('Diagnostic build unexpectedly changed RAW/VSYNC configuration')
    objects=[]
    for name,source in [('state-object-trace',staged),
                        *[(p.stem,p) for p in (experimental/'750d_event_trace.c',
                                             experimental/'750d_event_trace_adapter.c',
                                             experimental/'750d_event_trace_menu.c')]]:
        obj=build/(name+'.o')
        subprocess.run([str(gcc),*common,'-c',str(source),'-o',str(obj)],cwd=platform,check=True)
        objects.append(obj)
    baseline=platform/'build-pc-full/magiclantern'
    ld=ld_lines[0]
    linker=Path(ld[0]).with_suffix('.exe')
    output=build/'magiclantern-trace.elf'
    link=[]
    replaced=False
    i=1
    while i<len(ld):
        value=ld[i]
        if value=='-o':
            link+=['-o',str(output)]; i+=1
        elif value.startswith('-Map='):
            link.append('-Map='+str(build/'magiclantern-trace.map'))
        elif value=='build-pc-full/state-object.o':
            link+=list(map(str,objects)); replaced=True
        else: link.append(value)
        i+=1
    if not replaced:
        raise RuntimeError('Baseline link plan has no state-object object to replace')
    subprocess.run([str(linker),*link],cwd=platform,check=True)
    nm=gcc.with_name('arm-none-eabi-nm.exe')
    def undefined(path):
        return {s.split()[-1] for s in subprocess.check_output([str(nm),'-u',str(path)],text=True).splitlines()}
    control=build/'magiclantern-control.elf'
    control_link=[]
    i=1
    while i<len(ld):
        value=ld[i]
        if value=='-o':
            control_link+=['-o',str(control)]; i+=1
        elif value.startswith('-Map='):
            control_link.append('-Map='+str(build/'magiclantern-control.map'))
        else: control_link.append(value)
        i+=1
    subprocess.run([str(linker),*control_link],cwd=platform,check=True)
    old_undefined,new_undefined=undefined(control),undefined(output)
    if undefined(baseline)!=old_undefined:
        raise RuntimeError('Control relink changed baseline unresolved symbols')
    if new_undefined!=old_undefined or any(s.startswith('ml750d_trace_') for s in new_undefined):
        raise RuntimeError('Diagnostic relink introduced unresolved symbols')
    symbols=subprocess.check_output([str(nm),str(output)],text=True)
    defined={s.split()[-1] for s in symbols.splitlines() if len(s.split())==3}
    expected={'ml750d_trace_before','ml750d_trace_after','ml750d_trace_request',
              'ml750d_trace_export','ml750d_trace_get_status','task_create_trace_menu_init'}
    if not expected<=defined:
        raise RuntimeError('Diagnostic core is missing observer/control/menu definitions')
    size=gcc.with_name('arm-none-eabi-size.exe')
    sizes_text=subprocess.check_output([str(size),str(control),str(output)],text=True)
    sizes={}
    for label,line in zip(('control','diagnostic'),sizes_text.splitlines()[1:]):
        values=line.split()
        sizes[label]=dict(zip(('text','data','bss','total'),map(int,values[:4])))
    report={'passed':True,'pinned_revision':revision,
            'baseline_core_sha256':hashlib.sha256(baseline.read_bytes()).hexdigest(),
            'diagnostic_core_sha256':hashlib.sha256(output.read_bytes()).hexdigest(),
            'control_core_sha256':hashlib.sha256(control.read_bytes()).hexdigest(),
            'full_core_relinked':True,'new_unresolved_symbols':[],
            'baseline_unresolved_symbols':sorted(old_undefined),'sizes_bytes':sizes,'raw_and_vsync_macros_remain_disabled':True,
            'linked_observer_control_export_menu':True,'upstream_source_modified':False,
            'qemu_configured_baseline':True,'camera_loader_or_install_package_built':False,
            'camera_boot_or_execution':False,'camera_raw_source_enabled':False}
    (build/'core-link-report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report,indent=2))

if __name__=='__main__':
    main()
