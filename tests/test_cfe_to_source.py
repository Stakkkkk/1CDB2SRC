import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch


MODULE = Path(__file__).resolve().parents[1]/'cfe_to_source.py'
SPEC = importlib.util.spec_from_file_location('cfe_to_source', MODULE)
adapter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(adapter)

ROOT_UUID = '46dbf3ea-f512-47bd-be1f-90a77ecd1f09'
MODULE_ROW = ROOT_UUID+'.6'
MODULE_PATH = 'Ext/ManagedApplicationModule.bsl'
MODULE_TEXT = b'\xef\xbb\xbf// neutral fixture\r\n'
CONFIG = f'''<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.20">
<Configuration uuid="{ROOT_UUID}"><Properties><ObjectBelonging>Adopted</ObjectBelonging>
<Name>NeutralExtension</Name><ConfigurationExtensionPurpose>AddOn</ConfigurationExtensionPurpose>
<NamePrefix>Neutral_</NamePrefix><ConfigurationExtensionCompatibilityMode>Version8_3_27</ConfigurationExtensionCompatibilityMode>
</Properties></Configuration></MetaDataObject>'''.encode()
DCS_UUID = 'a826cdd3-e80f-4d2d-9906-20cb70e131b1'
DCS_DESCRIPTOR = 'Reports/NeutralReport/Templates/NeutralSchema.xml'
DCS_BODY = 'Reports/NeutralReport/Templates/NeutralSchema/Ext/Template.xml'
DCS_XML = f'''<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.20"><Template uuid="{DCS_UUID}">
<Properties><Name>NeutralSchema</Name><TemplateType>DataCompositionSchema</TemplateType></Properties>
</Template></MetaDataObject>'''.encode()
DCS_ERROR = ('[error dcs.settings-canonicalize.transliterate unsupported] '
             '[error dcs.settings-canonicalize.transliterate unsupported] settings variant 5: '
             'no typed cohort described the document and the storage-to-source transliteration could not account for its bytes')


def row(name, *paths, message=None):
    entry = {'logical_name':name, 'logical_key':name, 'part_count':1, 'packed_bytes':20,
             'disposition':'supported' if paths else 'opaque', 'outputs':list(paths)}
    if message is not None:
        entry['message'] = message
    return entry


def dcs_failure(engine, path=DCS_BODY, reason=DCS_ERROR):
    failed = row(DCS_UUID+'.0', message=f'failed to normalize native data-composition source asset {path}: {reason}')
    failed['disposition'] = 'failed'
    engine.entries.extend([row(DCS_UUID, DCS_DESCRIPTOR), failed])
    engine.files[DCS_DESCRIPTOR] = DCS_XML
    engine.error = True


class StubEngine:
    source = '/input/source.cfe'
    output = '/output/xml'
    identity = {'backend':'test-fixture'}
    cleanup_confirmed = True

    def __init__(self, args, source, root, command_prefix):
        self.tree = root/'_native'/'xml'
        self.entries = [row(ROOT_UUID, 'Configuration.xml'), row(MODULE_ROW, MODULE_PATH),
                        row('configinfo', message=adapter.SERVICE_MESSAGE)]
        self.files = {'Configuration.xml': CONFIG, 'ConfigDumpInfo.xml': b'<ConfigDumpInfo/>',
                      MODULE_PATH: MODULE_TEXT, 'Ext/Picture.bin': b'non-analysis resource'}
        self.error = False
        self.before_exit = lambda: None
        self.mutate_report = lambda report: None
        args.mutate(self)

    def run(self, arguments, phase):
        if phase == 'help':
            return SimpleNamespace(returncode=0, stdout=b'--platform', stderr=b'')
        assert '--metadata-only' not in arguments
        for name, payload in self.files.items():
            path = self.tree/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        self.before_exit()
        counts = {key:sum(row['disposition']==key for row in self.entries) for key in ['supported','opaque','failed']}
        errors = [{'code':'entry_export_failed', 'message':f"{counts['failed']} CF storage entries could not be exported"}] if counts['failed'] else []
        report = {'schema_version':1, 'command':'export', 'ok':not self.error, 'errors':errors,
                  'input':self.source, 'output_dir':self.output, 'source_version':'2.20',
                  'profile':{'id':'storage:cf-cli', 'compression':'raw-deflate', 'compression_source':'explicit_cli_contract'},
                  'export':{'output_dir':self.output, 'source_version':'2.20', 'files_written':len(self.files),
                            'storage':{'schema_version':1, 'physical_entries':len(self.entries),
                                       'logical_entries':len(self.entries), 'entries':self.entries, **counts}}}
        self.mutate_report(report)
        if self.error:
            return SimpleNamespace(returncode=2, stdout=b'', stderr=json.dumps(report).encode())
        return SimpleNamespace(returncode=0, stdout=json.dumps(report).encode(), stderr=b'')

    def finish(self):
        pass


class ExportForStaticAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.source = self.work/'neutral.cfe'
        self.source.write_bytes(b'synthetic input')

    def export(self, name, mutate=lambda engine:None, allow_partial=False):
        self.output = self.work/name
        args = SimpleNamespace(input=self.source, output=self.output, platform='8.3.27',
                               engine=None, docker_cli='docker', mutate=mutate, allow_partial=allow_partial,
                               operation_owner='d32d' * 8)
        with patch.object(adapter, 'DockerEngine', StubEngine):
            return adapter.produce(args)

    def test_no_sources_requires_complete_valid_extension(self):
        def metadata_only(engine):
            del engine.files[MODULE_PATH]
            engine.entries = [entry for entry in engine.entries if entry['logical_name'] != MODULE_ROW]

        with self.assertRaises(adapter.NoSourcesError):
            self.export('only-metadata', metadata_only)
        failure = json.loads((self.output/'failure.json').read_bytes())
        self.assertEqual(failure['code'], 'no_sources')
        self.assertFalse(failure['completion_published'])
        self.assertFalse((self.output/'completion.json').exists())

        def corrupt(engine):
            metadata_only(engine)
            engine.files['Configuration.xml'] = b'<wrong/>'

        def partial(engine):
            metadata_only(engine)
            del engine.files['ConfigDumpInfo.xml']

        for name, mutate in [('bad', corrupt), ('partial', partial)]:
            with self.assertRaises(adapter.ExportError):
                self.export(name, mutate, allow_partial=True)
            self.assertNotIn('code', json.loads((self.output/'failure.json').read_bytes()))

    def test_content_origin_and_full_filtered_manifest(self):
        result = self.export('good')
        self.assertEqual(result['schema'], adapter.SCHEMA)
        self.assertEqual(result['coverage'], 'complete')
        self.assertEqual(result['input'], adapter.fact(self.source))
        self.assertEqual(result['configuration']['uuid'], ROOT_UUID)
        self.assertEqual(result['bsl_files'], 1)
        self.assertEqual(result['operation_owner'], 'd32d' * 8)
        self.assertEqual(result['non_analysis_files'], 1)
        self.assertEqual(result['storage_control_rows_not_emitted'], ['configinfo'])
        self.assertEqual(json.loads((self.output/'completion.json').read_text('utf-8')), result)
        self.assertEqual(set(result['files']), {'Configuration.xml','ConfigDumpInfo.xml',MODULE_PATH})
        self.assertEqual((self.output/'xml'/MODULE_PATH).read_bytes(), MODULE_TEXT)
        self.assertFalse((self.output/'xml'/'Ext'/'Picture.bin').exists())
        self.assertEqual(adapter.fact(self.output/'engine-output.json'), result['engine_output_manifest'])
        all_files = json.loads((self.output/'engine-output.json').read_text('utf-8'))
        self.assertIn('Ext/Picture.bin', all_files)
        for name, info in result['files'].items():
            self.assertEqual(adapter.fact(self.output/'xml'/name), info)

    def test_opaque_and_diagnostic_rows_require_explicit_partial_mode(self):
        def mutate(engine):
            engine.entries.append(row('opaque-row', message='unsupported module record'))
            engine.entries[0]['message'] = 'explicit limitation from extension writer'

        with self.assertRaisesRegex(adapter.ExportError, '--allow-partial'):
            self.export('strict', mutate)
        self.assertFalse((self.output/'completion.json').exists())
        result = self.export('partial', mutate, allow_partial=True)
        self.assertEqual(result['coverage'], 'partial')
        self.assertEqual({item['kind'] for item in result['limitations']},
                         {'opaque_storage_entry', 'storage_entry_diagnostic'})
        self.assertEqual(result['bsl_files'], 1)

    def test_engine_exit_is_never_partial_success(self):
        def mutate(engine):
            engine.error = True

        with self.assertRaises(adapter.ExportError):
            self.export('engine-error', mutate, allow_partial=True)
        self.assertFalse((self.output/'completion.json').exists())

    def test_exact_dcs_xml_body_failure_is_only_an_explicit_partial_result(self):
        with self.assertRaises(adapter.ExportError):
            self.export('dcs-strict', dcs_failure)
        self.assertFalse((self.output/'completion.json').exists())
        result = self.export('dcs-partial', dcs_failure, allow_partial=True)
        self.assertEqual(result['coverage'], 'partial')
        self.assertEqual(result['native_engine_exit_code'], 2)
        self.assertEqual(result['bsl_files'], 1)
        self.assertIn(DCS_DESCRIPTOR, result['files'])
        self.assertNotIn(DCS_BODY, result['files'])
        self.assertEqual(result['engine_report_stream'], 'stderr')
        self.assertEqual(result['limitations'][0]['kind'], 'unsupported_dcs_template_body')
        self.assertEqual(result['limitations'][0]['path'], DCS_BODY)

    def test_other_failed_assets_or_unproven_dcs_body_are_refused(self):
        def wrong_error(engine):
            dcs_failure(engine, reason=DCS_ERROR.replace('transliterate', 'writer'))

        def wrong_asset(engine):
            dcs_failure(engine, path=MODULE_PATH)

        def wrong_owner(engine):
            dcs_failure(engine)
            engine.files[DCS_DESCRIPTOR] = DCS_XML.replace(b'DataCompositionSchema', b'TextDocument')

        def wrong_count(engine):
            dcs_failure(engine)
            engine.mutate_report = lambda report: report['export']['storage'].update(failed=2)

        for mutate in (wrong_error, wrong_asset, wrong_owner, wrong_count):
            with self.subTest(case=mutate.__name__):
                with self.assertRaises(adapter.ExportError):
                    self.export(mutate.__name__, mutate, allow_partial=True)
                self.assertFalse((self.output/'completion.json').exists())

    def test_plain_configuration_or_zero_bsl_is_refused(self):
        for name, mutate in [
            ('plain', lambda engine: engine.files.update({'Configuration.xml':CONFIG.replace(b'Adopted', b'Native')})),
            ('empty-bsl', lambda engine: engine.files.update({MODULE_PATH:b'\xef\xbb\xbf\r\n'})),
        ]:
            with self.subTest(name=name):
                with self.assertRaises(adapter.ExportError):
                    self.export(name, mutate, allow_partial=True)
                self.assertFalse((self.output/'completion.json').exists())

    def test_unattributed_bsl_or_dtd_is_refused(self):
        for name, path, payload in [
            ('unattributed', 'Ext/Unattributed.bsl', MODULE_TEXT),
            ('doctype', 'Ext/Other.xml', b'<!DOCTYPE doc SYSTEM "example"><doc/>'),
        ]:
            with self.subTest(name=name):
                with self.assertRaises(adapter.ExportError):
                    self.export(name, lambda engine: engine.files.update({path:payload}), allow_partial=True)
                self.assertFalse((self.output/'completion.json').exists())

    def test_form_sidecar_is_accepted_only_with_its_reported_form(self):
        form_path = 'Catalogs/Foo/Forms/Bar/Ext/Form.xml'
        sidecar = 'Catalogs/Foo/Forms/Bar/Ext/Form/Module.bsl'

        def mutate(engine):
            engine.entries[1] = row(MODULE_ROW, form_path)
            del engine.files[MODULE_PATH]
            engine.files[form_path] = b'<Form/>'
            engine.files[sidecar] = MODULE_TEXT

        result = self.export('form-sidecar', mutate)
        self.assertEqual(result['bsl_files'], 1)
        self.assertIn(sidecar, result['files'])

    def test_changed_input_never_gets_completion(self):
        def mutate(engine):
            engine.before_exit = lambda: self.source.write_bytes(b'changed during export')

        with self.assertRaises(adapter.ExportError):
            self.export('changed-input', mutate)
        self.assertFalse((self.output/'completion.json').exists())

    def test_invalid_mount_path_refused_before_creating_output(self):
        with self.assertRaisesRegex(adapter.ExportError, 'Docker mount'):
            self.export('invalid,docker-csv')
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
