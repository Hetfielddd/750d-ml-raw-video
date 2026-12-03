# SPDX-License-Identifier: GPL-2.0-or-later
"""Inspect a stopped research event journal; never infer completed sensor frames."""
import argparse
import json
from pathlib import Path
import struct

CAPACITY, HEADER_WORDS, RECORD_WORDS = 64, 7, 23
SIZE = 4 * (HEADER_WORDS + CAPACITY * RECORD_WORDS)


def inspect_trace(data):
    if len(data) != SIZE:
        raise ValueError('Expected one complete 750D trace object')
    version, state, reason, limit, count, active, serial = struct.unpack_from('<7I',data)
    if (version != 1 or state != 3 or active != 0 or not 1 <= limit <= CAPACITY
            or count > limit or reason not in range(1,6)
            or reason == 1 and count != limit):
        raise ValueError('Unsupported, active or inconsistent trace header')
    records, previous = [], 0
    for index in range(count):
        words = struct.unpack_from('<23I',data,4*HEADER_WORDS+index*4*RECORD_WORDS)
        token, event, old_state, new_state, result = words[:5]
        if not previous < token <= serial or event not in (3,4,5) or old_state not in (3,4,5,6):
            raise ValueError('Invalid event identity or non-monotonic trace token')
        previous = token
        samples = []
        for values in (words[5:14],words[14:23]):
            vd_before,candidate,a,b,c,flag,width,height,vd_after = values
            samples.append({'vd_before':vd_before,'vd_after':vd_after,
                            'counter_changed_during_sample':vd_before != vd_after,
                            'candidate':hex(candidate),'config_104':hex(a),
                            'config_112':hex(b),'config_116':hex(c),
                            'format_flag':flag,'width':width,'height':height})
        records.append({'token':token,'event':event,'old_state':old_state,
                        'new_state':new_state,'transition_result':hex(result),
                        'before':samples[0],'after':samples[1]})
    return {'version':version,'stop_reason':{1:'full',2:'manual',3:'reentry',
            4:'bad_pair',5:'token_exhausted'}[reason], 'record_count':count,
            'records':records,'completed_sensor_frame_inferred':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace_object',type=Path)
    args=parser.parse_args()
    print(json.dumps(inspect_trace(args.trace_object.read_bytes()),indent=2))


if __name__ == '__main__':
    main()
