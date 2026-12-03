# SPDX-License-Identifier: GPL-2.0-or-later
"""Replay the bounded 750D probes and compare their saved JSON evidence.

Requires the private identified main-code record and Unicorn. Does not boot,
install, emulate sensor DMA, regenerate evidence or enable camera bindings.
"""
import argparse
import hashlib
import importlib
import json
from pathlib import Path

from decrypt_750d_fir import MAIN_SHA256


EVIDENCE_NAMES = {
    'completion': 'completion-events',
    'raw_route': 'raw-address-route',
    'shadow_read': 'register-shadows',
}


def verify(data, root):
    if len(data) != 0xcfb688 or hashlib.sha256(data).hexdigest() != MAIN_SHA256:
        raise ValueError('Expected the identified 750D 1.1.0 main-code record')
    # Keep the same length for the hash-rejection check.
    changed = bytearray(data)
    changed[0] ^= 1
    changed = bytes(changed)
    results = []
    for path in sorted((root / 'scripts').glob('probe_750d_*.py')):
        suffix = path.stem.removeprefix('probe_750d_')
        name = EVIDENCE_NAMES.get(suffix, suffix.replace('_', '-'))
        evidence = root / 'docs' / 'evidence' / f'750d-{name}.json'
        expected = json.loads(evidence.read_text(encoding='utf-8'))
        module = importlib.import_module(path.stem)
        for invalid in (b'', changed):
            try:
                module.probe(invalid)
            except ValueError:
                pass
            else:
                raise RuntimeError(f'{path.stem} accepted an unidentified input')
        actual = json.loads(json.dumps(module.probe(data)))
        if actual != expected:
            raise RuntimeError(f'{path.stem} differs from {evidence.name}')
        results.append({'probe': path.stem, 'evidence_matches': True,
                        'wrong_length_rejected': True, 'wrong_hash_rejected': True})
    if not results:
        raise RuntimeError('No native probes were discovered')
    from probe_750d_raw_command_order import probe as command_order_probe
    for invalid in (b'', changed):
        try:
            command_order_probe(invalid, check_raw_stop=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('RAW stop replay accepted an unidentified main record')
    expected_stop = json.loads((root / 'docs/evidence/750d-raw-stop.json').read_text(encoding='utf-8'))
    if command_order_probe(data, check_raw_stop=True) != expected_stop:
        raise RuntimeError('RAW stop replay differs from saved evidence')
    from probe_750d_driver_stop_gate import probe as driver_stop_probe
    for invalid in (b'', changed):
        try:
            driver_stop_probe(invalid, full_stop=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('Full driver stop accepted an unidentified main record')
    expected_driver_stop = json.loads((root / 'docs/evidence/750d-driver-stop.json').read_text(encoding='utf-8'))
    if driver_stop_probe(data, full_stop=True) != expected_driver_stop:
        raise RuntimeError('Full driver stop differs from saved evidence')
    try:
        driver_stop_probe(data, active_processing=True)
    except ValueError:
        pass
    else:
        raise RuntimeError('Active processing accepted a missing full-stop mode')
    for invalid in (b'', changed):
        try:
            driver_stop_probe(invalid, full_stop=True, active_processing=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('Active driver stop accepted an unidentified main record')
    expected_active_stop = json.loads((root / 'docs/evidence/750d-driver-stop-active.json').read_text(encoding='utf-8'))
    if driver_stop_probe(data, full_stop=True, active_processing=True) != expected_active_stop:
        raise RuntimeError('Active driver stop differs from saved evidence')
    from probe_750d_copy_sync import probe as copy_sync_probe
    for invalid in (b'', changed):
        try:
            copy_sync_probe(invalid, context_lifecycle=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('Copy-context replay accepted an unidentified main record')
    expected_copy_context = json.loads((root / 'docs/evidence/750d-copy-context.json').read_text(encoding='utf-8'))
    if copy_sync_probe(data, context_lifecycle=True) != expected_copy_context:
        raise RuntimeError('Copy-context replay differs from saved evidence')
    try:
        copy_sync_probe(data, context_lifecycle=True, cache_operands=True)
    except ValueError:
        pass
    else:
        raise RuntimeError('Copy replay accepted incompatible modes')
    for invalid in (b'', changed):
        try:
            copy_sync_probe(invalid, cache_operands=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('Copy-cache replay accepted an unidentified main record')
    expected_copy_cache = json.loads((root / 'docs/evidence/750d-copy-cache.json').read_text(encoding='utf-8'))
    if copy_sync_probe(data, cache_operands=True) != expected_copy_cache:
        raise RuntimeError('Copy-cache replay differs from saved evidence')
    from probe_750d_evf_readout_source import probe as evf_readout_probe
    for invalid in (b'', changed):
        try:
            evf_readout_probe(invalid, queued_dispatch=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('EVF queued dispatch accepted an unidentified main record')
    expected_evf_queue = json.loads((root / 'docs/evidence/750d-evf-task-context.json').read_text(encoding='utf-8'))
    if evf_readout_probe(data, queued_dispatch=True) != expected_evf_queue:
        raise RuntimeError('EVF queued dispatch differs from saved evidence')
    from probe_750d_secondary_ring import probe as secondary_ring_probe
    for invalid in (b'', changed):
        try:
            secondary_ring_probe(invalid, evf_packet=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('EVF ring packet replay accepted an unidentified main record')
    expected_ring_packet = json.loads((root / 'docs/evidence/750d-evf-ring-packet.json').read_text(encoding='utf-8'))
    if secondary_ring_probe(data, evf_packet=True) != expected_ring_packet:
        raise RuntimeError('EVF ring packet replay differs from saved evidence')
    return {'passed': True, 'probe_count': len(results), 'probes': results,
            'evf_ring_packet': {'evidence_matches': True, 'wrong_length_rejected': True,
                                'wrong_hash_rejected': True},
            'raw_stop': {'evidence_matches': True, 'wrong_length_rejected': True,
                         'wrong_hash_rejected': True},
            'driver_stop': {'evidence_matches': True, 'wrong_length_rejected': True,
                            'wrong_hash_rejected': True},
            'driver_stop_active': {'evidence_matches': True, 'wrong_length_rejected': True,
                                   'wrong_hash_rejected': True, 'unsupported_mode_rejected': True},
            'copy_context': {'evidence_matches': True, 'wrong_length_rejected': True,
                             'wrong_hash_rejected': True},
            'copy_cache': {'evidence_matches': True, 'wrong_length_rejected': True,
                           'wrong_hash_rejected': True, 'incompatible_modes_rejected': True},
            'evf_task_context': {'evidence_matches': True, 'wrong_length_rejected': True,
                                 'wrong_hash_rejected': True},
            'camera_accessed': False, 'sensor_dma_emulated': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('main_record', type=Path)
    parser.add_argument('--property-record', type=Path,
                        help='Also replay the dual-record native RAW property lookup')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    data = args.main_record.read_bytes()
    report = verify(data, root)
    if args.property_record:
        from inspect_750d_raw_property import inspect
        from probe_750d_raw_dump import probe as dump_probe
        from probe_750d_raw_geometry_source import probe as geometry_source_probe
        properties = args.property_record.read_bytes()
        try:
            geometry_source_probe(data, alternate_geometry=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('Alternate geometry accepted a missing property record')
        try:
            geometry_source_probe(data, property_record=properties, publish_history=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('History publication accepted an unsupported replay mode')
        try:
            geometry_source_probe(data, property_record=properties,
                                  alternate_geometry=True, movie_property=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('Movie property accepted a missing history-publication stage')
        try:
            geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                  publish_history=True, select_movie_row=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('Movie row selection accepted a missing movie-property stage')
        try:
            geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                  publish_history=True, movie_property=True, writer_geometry=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('Writer geometry accepted a missing native movie-row selection')
        try:
            geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                  publish_history=True, movie_property=True,
                                  select_movie_row=True, writer_dispatch=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('Writer dispatch accepted a missing writer-geometry stage')
        for extra in ({'selector_history': True},
                      {'select_movie_row': True, 'writer_geometry': True, 'selector_history': True},
                      {'select_movie_row': True, 'initialize_mode_rows': True},
                      {'select_movie_row': True, 'selector_history': True, 'selected_writer': True},
                      {'selected_address_fields': True},
                      {'selected_parameter_copy': True},
                      {'publisher_address_fields': True}):
            try:
                geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                      publish_history=True, movie_property=True, **extra)
            except ValueError:
                pass
            else:
                raise RuntimeError('History selector accepted missing prerequisites or conditional writer mode')
        changed_main, changed_properties = bytearray(data), bytearray(properties)
        changed_main[0] ^= 1
        changed_properties[0] ^= 1
        for code, table in ((b'', properties), (bytes(changed_main), properties),
                            (data, b''), (data, bytes(changed_properties))):
            for operation in (lambda: inspect(code, table),
                              lambda: dump_probe(code, property_record=table),
                              lambda: geometry_source_probe(code, property_record=table),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True,
                                                            movie_property=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True,
                                                            movie_property=True,
                                                            select_movie_row=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True,
                                                            movie_property=True,
                                                            select_movie_row=True,
                                                            writer_geometry=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True,
                                                            movie_property=True,
                                                            select_movie_row=True,
                                                            writer_geometry=True,
                                                            writer_dispatch=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True,
                                                            movie_property=True,
                                                            select_movie_row=True,
                                                            selector_history=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True,
                                                            movie_property=True,
                                                            select_movie_row=True,
                                                            selector_history=True,
                                                            initialize_mode_rows=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True,
                                                            movie_property=True,
                                                            select_movie_row=True,
                                                            selector_history=True,
                                                            initialize_mode_rows=True,
                                                            selected_writer=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True,
                                                            movie_property=True,
                                                            select_movie_row=True,
                                                            selector_history=True,
                                                            initialize_mode_rows=True,
                                                            selected_writer=True,
                                                            selected_address_fields=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True,
                                                            movie_property=True,
                                                            select_movie_row=True,
                                                            selector_history=True,
                                                            initialize_mode_rows=True,
                                                            selected_writer=True,
                                                            selected_address_fields=True,
                                                            selected_parameter_copy=True),
                              lambda: geometry_source_probe(code, property_record=table,
                                                            alternate_geometry=True,
                                                            publish_history=True,
                                                            movie_property=True,
                                                            select_movie_row=True,
                                                            selector_history=True,
                                                            initialize_mode_rows=True,
                                                            selected_writer=True,
                                                            selected_address_fields=True,
                                                            selected_parameter_copy=True,
                                                            publisher_address_fields=True)):
                try:
                    operation()
                except ValueError:
                    pass
                else:
                    raise RuntimeError('RAW property lookup accepted an unidentified input')
        expected = json.loads((root / 'docs/evidence/750d-raw-property.json').read_text(encoding='utf-8'))
        if inspect(data, properties) != expected:
            raise RuntimeError('RAW property lookup differs from saved evidence')
        report['raw_property'] = {'evidence_matches': True,
                                  'both_record_length_and_hash_rejections': True}
        expected_profile = json.loads((root / 'docs/evidence/750d-raw-profile.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties) != expected_profile:
            raise RuntimeError('Original RAW profile replay differs from saved evidence')
        report['raw_profile'] = {'evidence_matches': True,
                                 'both_record_length_and_hash_rejections': True}
        expected_alternate = json.loads((root / 'docs/evidence/750d-raw-alternate-geometry.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True) != expected_alternate:
            raise RuntimeError('Original alternate geometry replay differs from saved evidence')
        report['raw_alternate_geometry'] = {'evidence_matches': True,
                                            'both_record_length_and_hash_rejections': True}
        expected_history = json.loads((root / 'docs/evidence/750d-raw-history-geometry.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties,
                                 alternate_geometry=True, publish_history=True) != expected_history:
            raise RuntimeError('Native history geometry replay differs from saved evidence')
        report['raw_history_geometry'] = {'evidence_matches': True,
                                         'both_record_length_and_hash_rejections': True}
        expected_movie = json.loads((root / 'docs/evidence/750d-raw-movie-geometry.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                 publish_history=True, movie_property=True) != expected_movie:
            raise RuntimeError('Native movie-property geometry replay differs from saved evidence')
        report['raw_movie_geometry'] = {'evidence_matches': True,
                                       'both_record_length_and_hash_rejections': True}
        expected_view = json.loads((root / 'docs/evidence/750d-raw-view-selection.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                 publish_history=True, movie_property=True,
                                 select_movie_row=True) != expected_view:
            raise RuntimeError('Native view selection replay differs from saved evidence')
        report['raw_view_selection'] = {'evidence_matches': True,
                                       'both_record_length_and_hash_rejections': True}
        expected_writer = json.loads((root / 'docs/evidence/750d-raw-writer-geometry.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                 publish_history=True, movie_property=True,
                                 select_movie_row=True, writer_geometry=True) != expected_writer:
            raise RuntimeError('Native writer geometry replay differs from saved evidence')
        report['raw_writer_geometry'] = {'evidence_matches': True,
                                         'both_record_length_and_hash_rejections': True,
                                         'unsupported_replay_mode_rejected': True}
        expected_dispatch = json.loads((root / 'docs/evidence/750d-raw-writer-dispatch.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                 publish_history=True, movie_property=True,
                                 select_movie_row=True, writer_geometry=True,
                                 writer_dispatch=True) != expected_dispatch:
            raise RuntimeError('Native writer dispatch replay differs from saved evidence')
        report['raw_writer_dispatch'] = {'evidence_matches': True,
                                         'both_record_length_and_hash_rejections': True,
                                         'unsupported_replay_mode_rejected': True}
        expected_selector_history = json.loads((root / 'docs/evidence/750d-selector-history.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                 publish_history=True, movie_property=True,
                                 select_movie_row=True, selector_history=True) != expected_selector_history:
            raise RuntimeError('Native current-history selector replay differs from saved evidence')
        report['selector_history'] = {'evidence_matches': True,
                                     'both_record_length_and_hash_rejections': True,
                                     'unsupported_replay_modes_rejected': True}
        owner_flags_args=dict(property_record=properties, alternate_geometry=True,
                              publish_history=True, movie_property=True, select_movie_row=True,
                              selector_history=True, initialize_mode_rows=True, evf_owner_flags=True)
        changed_properties=bytearray(properties)
        changed_properties[0]^=1
        changed_code=bytearray(data)
        changed_code[0]^=1
        for invalid_code,invalid_properties in ((b'',properties),(bytes(changed_code),properties),
                                                 (data,b''),(data,bytes(changed_properties))):
            try:
                geometry_source_probe(invalid_code,**{**owner_flags_args,'property_record':invalid_properties})
            except ValueError:
                pass
            else:
                raise RuntimeError('EVF owner flags accepted an unidentified input')
        for unsupported in ({'initialize_mode_rows':False},{'selected_writer':True}):
            try:
                geometry_source_probe(data,**{**owner_flags_args,**unsupported})
            except ValueError:
                pass
            else:
                raise RuntimeError('EVF owner flags accepted an unsupported replay mode')
        expected_owner_flags=json.loads((root/'docs/evidence/750d-evf-owner-flags.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data,**owner_flags_args) != expected_owner_flags:
            raise RuntimeError('Native EVF owner flags differ from saved evidence')
        report['evf_owner_flags']={'evidence_matches':True,'both_record_length_and_hash_rejections':True,
                                   'unsupported_replay_modes_rejected':True}
        expected_mode_rows = json.loads((root / 'docs/evidence/750d-mode-row-initialization.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                 publish_history=True, movie_property=True, select_movie_row=True,
                                 selector_history=True, initialize_mode_rows=True) != expected_mode_rows:
            raise RuntimeError('Native mode-row initialization differs from saved evidence')
        report['mode_row_initialization'] = {'evidence_matches': True,
                                            'both_record_length_and_hash_rejections': True,
                                            'unsupported_replay_mode_rejected': True}
        expected_selected_writer = json.loads((root / 'docs/evidence/750d-selected-writer-geometry.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                 publish_history=True, movie_property=True, select_movie_row=True,
                                 selector_history=True, initialize_mode_rows=True,
                                 selected_writer=True) != expected_selected_writer:
            raise RuntimeError('Native selected-writer geometry differs from saved evidence')
        report['selected_writer_geometry'] = {'evidence_matches': True,
                                             'both_record_length_and_hash_rejections': True,
                                             'unsupported_replay_mode_rejected': True}
        expected_addresses = json.loads((root / 'docs/evidence/750d-selected-address-fields.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                 publish_history=True, movie_property=True, select_movie_row=True,
                                 selector_history=True, initialize_mode_rows=True,
                                 selected_writer=True, selected_address_fields=True) != expected_addresses:
            raise RuntimeError('Selected address-field controls differ from saved evidence')
        report['selected_address_fields'] = {'evidence_matches': True,
                                             'both_record_length_and_hash_rejections': True,
                                             'unsupported_replay_mode_rejected': True}
        expected_parameter_copy = json.loads((root / 'docs/evidence/750d-selected-parameter-copy.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                 publish_history=True, movie_property=True, select_movie_row=True,
                                 selector_history=True, initialize_mode_rows=True,
                                 selected_writer=True, selected_address_fields=True,
                                 selected_parameter_copy=True) != expected_parameter_copy:
            raise RuntimeError('Native selected parameter binding/copy differs from saved evidence')
        report['selected_parameter_copy'] = {'evidence_matches': True,
                                           'both_record_length_and_hash_rejections': True,
                                           'unsupported_replay_mode_rejected': True}
        expected_packet_addresses = json.loads((root / 'docs/evidence/750d-publisher-address-fields.json').read_text(encoding='utf-8'))
        if geometry_source_probe(data, property_record=properties, alternate_geometry=True,
                                 publish_history=True, movie_property=True, select_movie_row=True,
                                 selector_history=True, initialize_mode_rows=True,
                                 selected_writer=True, selected_address_fields=True,
                                 selected_parameter_copy=True, publisher_address_fields=True) != expected_packet_addresses:
            raise RuntimeError('Native pool/ring packet address publication differs from saved evidence')
        report['publisher_address_fields'] = {'evidence_matches': True,
                                             'both_record_length_and_hash_rejections': True,
                                             'unsupported_replay_mode_rejected': True}
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
