# SPDX-License-Identifier: GPL-2.0-or-later
"""Inspect a stopped research event journal; never infer completed sensor frames."""
import argparse
import json
from pathlib import Path
import struct

CAPACITY, HEADER_WORDS = 64, 7
FORMATS = {1: (9,23), 2: (12,29), 3: (22,49)}
SIZE = 4 * (HEADER_WORDS + CAPACITY * FORMATS[3][1])


def inspect_trace(data):
    if len(data) < 28:
        raise ValueError('Expected one complete 750D trace object')
    version=struct.unpack_from('<I',data)[0]
    if version not in FORMATS:
        raise ValueError('Unsupported trace version')
    sample_words, record_words=FORMATS[version]
    if len(data) != 4*(HEADER_WORDS+CAPACITY*record_words):
        raise ValueError('Expected one complete 750D trace object')
    version, state, reason, limit, count, active, serial = struct.unpack_from('<7I',data)
    if (state != 3 or active != 0 or not 1 <= limit <= CAPACITY
            or count > limit or reason not in range(1,6)
            or reason == 1 and count != limit):
        raise ValueError('Unsupported, active or inconsistent trace header')
    records, previous = [], 0
    for index in range(count):
        words = struct.unpack_from('<'+str(record_words)+'I',data,4*HEADER_WORDS+index*4*record_words)
        token, event, old_state, new_state, result = words[:5]
        if not previous < token <= serial or event not in (3,4,5) or old_state not in (3,4,5,6):
            raise ValueError('Invalid event identity or non-monotonic trace token')
        previous = token
        samples = []
        for values in (words[5:5+sample_words],words[5+sample_words:5+2*sample_words]):
            vd_before,candidate,a,b,c,flag,width,height,vd_after = values[:9]
            samples.append({'vd_before':vd_before,'vd_after':vd_after,
                            'counter_changed_during_sample':vd_before != vd_after,
                            'candidate':hex(candidate),'config_104':hex(a),
                            'config_112':hex(b),'config_116':hex(c),
                            'format_flag':flag,'width':width,'height':height})
            if version >= 2:
                samples[-1].update(dict(zip(('raw_enabled','restricted','requested_tag'),values[9:12])))
            if version >= 3:
                context,published,linked,check,parameter,mode,switch,pool,alternate,auxiliary=values[12:22]
                checks={0:'unavailable',1:'matched',2:'different_publication',3:'unsupported_address',4:'state_object_mismatch'}
                if check not in checks or check!=1 and any((switch,pool,alternate,auxiliary)):
                    raise ValueError('Invalid context observation or unqualified context fields')
                if (check==0 and context or check==2 and (not context or context==published)
                        or check in (1,3,4) and (not context or context!=published)
                        or check==1 and (context&3 or context==0x26b94 or not linked or linked==context
                                        or not 0x10000 <= (context&~0x40000000) <= 0x20000000-200)):
                    raise ValueError('Inconsistent context identity metadata')
                samples[-1].update({'handler_context':hex(context),'published_context':hex(published),
                    'context_state_object':hex(linked),'context_check':checks[check],
                    'global_parameter_state':parameter,'mode_index':mode,
                    'context_switch_state':switch if check==1 else None,
                    'context_pool23':pool if check==1 else None,
                    'context_alternate':alternate if check==1 else None,
                    'context_auxiliary':auxiliary if check==1 else None})
        records.append({'token':token,'event':event,'old_state':old_state,
                        'new_state':new_state,'transition_result':hex(result),
                        'before':samples[0],'after':samples[1]})
    return {'version':version,'stop_reason':{1:'full',2:'manual',3:'reentry',
            4:'bad_pair',5:'token_exhausted'}[reason], 'record_count':count,
            'records':records,'completed_sensor_frame_inferred':False}


def summarize_trace(report):
    events=[r['event'] for r in report['records']]
    samples=[r[phase] for r in report['records'] for phase in ('before','after')]
    known=[s['raw_enabled'] for s in samples if 'raw_enabled' in s]
    raw_line=(f"RAW enable flag set in {sum(bool(x) for x in known)}/{len(known)} snapshots."
              if known else "RAW enable flag was not recorded in version 1.")
    changed=sum(s['counter_changed_during_sample'] for s in samples)
    context_line=''
    if report['version']>=3:
        matched=sum(s['context_check']=='matched' for s in samples)
        context_line=f'Context identity checks matched in {matched}/{len(samples)} snapshots; this is not a frame lease.\n'
    return (f"Event journal v{report['version']}; transitions: {report['record_count']}; "
            f"stopped: {report['stop_reason']}.\n"
            f"Vertical timing: {events.count(3)}; parameter setup: {events.count(4)}; "
            f"readout notices: {events.count(5)}.\n{raw_line}\n"
            f"Counter changed within {changed}/{len(samples)} snapshots.\n{context_line}"
            "This journal does not establish a completed sensor frame.")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace_object',type=Path)
    parser.add_argument('--summary',action='store_true',help='Print a short plain-language report')
    args=parser.parse_args()
    report=inspect_trace(args.trace_object.read_bytes())
    print(summarize_trace(report) if args.summary else json.dumps(report,indent=2))


if __name__ == '__main__':
    main()
