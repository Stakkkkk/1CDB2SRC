"""Neutral subprocess contract tests; no Docker, 1C, DB or client fixtures.

The fake Docker CLI is a separate Python process. It emits fixed, inert XML
definitions and exercises the real adapter's admission/ownership/readback path.
"""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

MODULE = Path(__file__).resolve().parents[1]/'cfe_to_xml.py'
spec = importlib.util.spec_from_file_location('cfe_metadata_adapter_under_test', MODULE)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)

FAKE_DOCKER = r'''
from pathlib import Path
import hashlib,json,sys,time
home=Path(sys.argv[1]);mode=sys.argv[2];args=sys.argv[3:]
with (home/'calls.jsonl').open('a',encoding='utf-8') as log:log.write(json.dumps(args)+'\n')
if args[:2]==['image','inspect']:
 print(args[-1]);sys.exit(0)
if args[0]=='create':
 labels={args[i+1].split('=',1)[0]:args[i+1].split('=',1)[1] for i,x in enumerate(args) if x=='--label'}
 phase=labels['cfe-metadata-phase'];cid=hashlib.sha256(str(home).encode()+phase.encode()).hexdigest()
 Path(args[args.index('--cidfile')+1]).write_text(cid,encoding='ascii')
 mounts=[args[i+1] for i,x in enumerate(args) if x=='--mount']
 image=next(i for i,x in enumerate(args) if x.startswith('sha256:'))
 state={'labels':labels,'mounts':mounts,'argv':args[image+1:]}
 (home/(cid+'.json')).write_text(json.dumps(state),encoding='utf-8');print(cid);sys.exit(0)
cid=args[-1];state=json.loads((home/(cid+'.json')).read_text('utf-8'))
if args[0]=='inspect':
 print(json.dumps(state['labels']));sys.exit(0)
if args[0]=='rm':
 state['removed']=True;(home/(cid+'.json')).write_text(json.dumps(state),encoding='utf-8');print(cid);sys.exit(0)
assert args[:2]==['start','--attach']
if state['labels']['cfe-metadata-phase']=='help':
 print('Usage: ibcmd-rs cf export\n  --metadata-only\n'+('  --allow-unresolved-defaults\n' if mode!='partial_no_flag' else '') if mode!='no_flag' else 'Usage: ibcmd-rs cf export')
 sys.exit(0)
if mode=='timeout':time.sleep(5)
if mode=='exit_failure':print('{"ok":false}',file=sys.stderr);sys.exit(2)
if mode=='bad_json':print('not json');sys.exit(0)
native=Path(next(x.split(',source=',1)[1].split(',target=',1)[0] for x in state['mounts'] if ',target=/output' in x))
out=native/'xml';out.mkdir()
ns='http://v8.1c.ru/8.3/MDClasses';platform=state['argv'][state['argv'].index('--platform')+1];dialect={'8.3.27':'2.20','8.5.1':'2.21'}[platform]
def document(kind,identity,name,children=''):
 internal=('<InternalInfo><ContainedObject xmlns="http://v8.1c.ru/8.3/xcf/readable"><ObjectId>00000000-0000-4000-8000-000000000005</ObjectId></ContainedObject></InternalInfo>' if kind=='Configuration' else '')
 return ('<?xml version="1.0" encoding="UTF-8"?><MetaDataObject xmlns="'+ns+'" version="'+dialect+'"><'+kind+' uuid="'+identity+'">'+internal+'<Properties><Name>'+name+'</Name></Properties>'+children+'</'+kind+'></MetaDataObject>')
texts={
 'Configuration.xml':document('Configuration','00000000-0000-4000-8000-000000000001','NeutralExtension','<ChildObjects><Enum>NE_State</Enum><Constant>NE_Flag</Constant></ChildObjects>'),
 'Enums/NE_State.xml':document('Enum','00000000-0000-4000-8000-000000000002','NE_State','<ChildObjects><EnumValue uuid="00000000-0000-4000-8000-000000000004"><Properties><Name>Ready</Name></Properties></EnumValue></ChildObjects>'),
 'Constants/NE_Flag.xml':document('Constant','00000000-0000-4000-8000-000000000003','NE_Flag')}
partial=mode.startswith('partial_') and mode!='partial_no_flag'
if partial:
 texts['Configuration.xml']=texts['Configuration.xml'].replace('</ChildObjects>','<DataProcessor>NE_Import</DataProcessor></ChildObjects>')
 fields='<ChildObjects><TabularSection uuid="00000000-0000-4000-8000-000000000007"><Properties><Name>Rows</Name></Properties><ChildObjects><Attribute uuid="00000000-0000-4000-8000-000000000008"><Properties><Name>Target</Name>'+('<FillValue>must not be emitted</FillValue>' if mode=='partial_field_present' else '')+'</Properties></Attribute></ChildObjects></TabularSection></ChildObjects>'
 texts['DataProcessors/NE_Import.xml']=document('DataProcessor','00000000-0000-4000-8000-000000000006','NE_Import',fields)
if mode.startswith('root_'):
 if mode!='root_extra':
  refs='<Subsystem>Shared</Subsystem>'+('<Subsystem>Shared</Subsystem>' if mode=='root_duplicate_reference' else '')
  texts['Configuration.xml']=texts['Configuration.xml'].replace('</ChildObjects>',refs+'</ChildObjects>')
 if mode!='root_nested_only':
  nested_ref='<ChildObjects><Subsystem>Shared</Subsystem></ChildObjects>' if mode=='root_nested_ok' else ''
  texts['Subsystems/Shared.xml']=document('Subsystem','00000000-0000-4000-8000-000000000011','Shared',nested_ref)
 if mode in ('root_nested_ok','root_nested_only'):
  texts['Subsystems/Shared/Subsystems/Shared.xml']=document('Subsystem','00000000-0000-4000-8000-000000000012','Shared')
 if mode=='root_duplicate_definition':
  texts['Subsystems/SharedCopy.xml']=document('Subsystem','00000000-0000-4000-8000-000000000013','Shared')
if mode=='missing_object':del texts['Enums/NE_State.xml']
if mode=='malformed_xml':texts['Constants/NE_Flag.xml']='<broken'
if mode=='duplicate_uuid':texts['Constants/NE_Flag.xml']=texts['Constants/NE_Flag.xml'].replace('00000000-0000-4000-8000-000000000003','00000000-0000-4000-8000-000000000002')
if mode=='wrong_dialect':texts={k:v.replace('version="'+dialect+'"','version="9.99"') for k,v in texts.items()}
if mode=='dtd':texts['Constants/NE_Flag.xml']='<!DOCTYPE x [<!ENTITY y "neutral">]>'+texts['Constants/NE_Flag.xml']
for name,text in texts.items():
 p=out/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text,encoding='utf-8')
if mode=='asset':(out/'not-metadata.bin').write_bytes(b'')
if mode=='outside_xml':(native/'unexpected.bsl').write_bytes(b'')
if mode=='source_changed':
 source=Path(next(x.split(',source=',1)[1].split(',target=',1)[0] for x in state['mounts'] if ',target=/input/source.cfe' in x));source.write_bytes(b'changed neutral fixture')
ids={'Subsystems/Shared.xml':'00000000-0000-4000-8000-000000000011','Subsystems/Shared/Subsystems/Shared.xml':'00000000-0000-4000-8000-000000000012','Subsystems/SharedCopy.xml':'00000000-0000-4000-8000-000000000013','DataProcessors/NE_Import.xml':'00000000-0000-4000-8000-000000000006','Configuration.xml':'00000000-0000-4000-8000-000000000001','Enums/NE_State.xml':'00000000-0000-4000-8000-000000000002','Constants/NE_Flag.xml':'00000000-0000-4000-8000-000000000003'}
entries=[{'logical_name':ids[name],'logical_key':ids[name],'disposition':'supported','outputs':[name]} for name in texts]
if mode=='asset':entries.append({'logical_name':'00000000-0000-4000-8000-000000000099','logical_key':'00000000-0000-4000-8000-000000000099','disposition':'supported','outputs':['not-metadata.bin']})
if mode=='swapped_outputs':entries[1]['outputs'],entries[2]['outputs']=entries[2]['outputs'],entries[1]['outputs']
if mode=='wrong_binding':entries[1]['logical_name']=entries[1]['logical_key']='00000000-0000-4000-8000-000000000099'
if mode=='duplicate_output':entries[2]['outputs']=entries[1]['outputs'][:]
if mode=='duplicate_record':entries[2]['logical_name']=entries[2]['logical_key']=entries[1]['logical_name']
if mode=='not_uuid':entries[1]['logical_name']='Enums/NE_State.xml'
if mode=='key_mismatch':entries[1]['logical_key']='00000000-0000-4000-8000-000000000099'
if mode=='multiple_outputs':entries[1]['outputs']*=2
opaque=1 if mode=='unsupported' else 0
if opaque:entries.append({'logical_name':'unsupported-definition','disposition':'opaque','outputs':[]})
report={'schema_version':1,'command':'export','ok':True,'input':'/input/source.cfe','output_dir':'/output/xml','source_version':dialect,'errors':[],
 'metadata_only':True,'metadata_scope':{'mode':'definitions_only','partial_tree':True,'config_dump_info':'omitted','module_bodies':'not_decoded_or_emitted','resource_bodies':'not_decoded_or_emitted','packed_payloads_read':True,'skipped_entries':[{'logical_name':'neutral-body','packed_bytes':3,'reason':'not_metadata_definition'}]},
 'export':{'output_dir':'/output/xml','source_version':dialect,'files_written':len(entries)-opaque,'storage':{'supported':len(entries)-opaque,'opaque':opaque,'failed':0,'entries':entries}}}
if partial:
 row={'owner_storage_uuid':'00000000-0000-4000-8000-000000000006','attribute_uuid':'00000000-0000-4000-8000-000000000008','xml_path':'DataProcessors/NE_Import.xml','property':'FillValue','pattern_type_uuids':['00000000-0000-4000-8000-000000000100'],'unresolved_owner_type_uuid':'00000000-0000-4000-8000-000000000101','value_uuid':'00000000-0000-0000-0000-000000000000','reason':'UNRESOLVED_EMPTY_REFERENCE_OWNER','substitution':False}
 report['metadata_scope']['unresolved_default_properties']=[row]
 report.update(ok=False,metadata_result_status='PARTIAL_UNRESOLVED_PROPERTIES',strict_success=False,errors=[{'code':'unresolved_default_properties','message':'one unresolved default'}])
 if mode=='partial_bad_path':row['xml_path']='../outside.xml'
 if mode=='partial_wrong_path':row['xml_path']='Enums/NE_State.xml'
 if mode=='partial_wrong_owner':row['owner_storage_uuid']='00000000-0000-4000-8000-000000000099'
 if mode=='partial_wrong_attribute':row['attribute_uuid']='00000000-0000-4000-8000-000000000099'
 if mode=='partial_non_uuid':row['attribute_uuid']='not-a-uuid'
 if mode=='partial_substituted':row['substitution']=True
 if mode=='partial_non_nil':row['value_uuid']='00000000-0000-4000-8000-000000000102'
 if mode=='partial_wrong_property':row['property']='Type'
 if mode=='partial_wrong_reason':row['reason']='unrecognized value'
 if mode=='partial_same_pattern_owner':row['unresolved_owner_type_uuid']=row['pattern_type_uuids'][0]
 if mode=='partial_duplicate':report['metadata_scope']['unresolved_default_properties'].append(dict(row))
 if mode=='partial_empty_ledger':report['metadata_scope']['unresolved_default_properties']=[]
 if mode=='partial_ordinary_success':report.update(ok=True,metadata_result_status=None,strict_success=None,errors=[])
 if mode=='partial_extra_error':report['errors'].append({'code':'entry_export_failed','message':'another failure'})
 if mode=='partial_strict_success':report['strict_success']=True
 if mode=='partial_opaque':
  report['export']['storage']['opaque']=1;report['export']['storage']['entries'].append({'logical_name':'00000000-0000-4000-8000-000000000099','logical_key':'00000000-0000-4000-8000-000000000099','disposition':'opaque','outputs':[]})
if mode=='missing_scope':del report['metadata_only']
if mode=='wrong_input':report['input']='/input/another.cfe'
if mode=='wrong_count':report['export']['files_written']+=1
if partial and mode not in ('partial_ordinary_success','partial_wrong_exit'):
 print(json.dumps(report),file=sys.stderr);sys.exit(2)
print(json.dumps(report))
'''


class CfeMetadataCliTests(unittest.TestCase):
    def setUp(self):
        # The owner registers the enclosing test run/temp scope before execution.
        self.temp = tempfile.TemporaryDirectory(prefix='neutral-cfe-cli-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root/'neutral.cfe'
        self.source.write_bytes(b'neutral fake input, not a platform configuration')
        self.fake = self.root/'fake_docker.py'
        self.fake.write_text(FAKE_DOCKER,encoding='utf-8')
        self.output = self.root/'new-output'

    def invoke(self, mode='ok', platform='8.3.27', seconds=15, allow_unresolved_defaults=False):
        args = adapter.parser().parse_args(['--input',str(self.source),'--output',str(self.output),
            '--docker-image','sha256:'+'1'*64,'--platform',platform,'--timeout',str(seconds)]
            + (['--allow-unresolved-defaults'] if allow_unresolved_defaults else []))
        return adapter.produce(args, docker_command=[sys.executable,'-I','-B',str(self.fake),str(self.root),mode])

    def calls(self):
        path=self.root/'calls.jsonl'
        return [json.loads(v) for v in path.read_text('utf-8').splitlines()] if path.exists() else []

    def expect_failure(self, mode):
        with self.assertRaises(adapter.ExportError):
            self.invoke(mode)
        self.assertFalse((self.output/'completion.json').exists())
        self.assertEqual(json.loads((self.output/'failure.json').read_text('utf-8'))['status'],'FAILED')
        return self.calls()

    def test_accepts_verified_definitions_with_scoped_exit_and_readonly_docker(self):
        before=self.source.read_bytes();result=self.invoke()
        self.assertEqual(self.source.read_bytes(),before)
        self.assertEqual(result['status'],adapter.STATUS)
        self.assertEqual(result['exit_code'],2)
        self.assertEqual(result['inventory']['configuration']['name'],'NeutralExtension')
        self.assertEqual(result['inventory']['uuid_declarations'],4)
        self.assertEqual(result['inventory']['configuration']['storage_uuid'],'00000000-0000-4000-8000-000000000001')
        self.assertEqual(result['inventory']['definition_binding_policy'],'DIRECT_STORAGE_UUID_EQUALS_TOP_XML_OBJECT_UUID')
        self.assertEqual(len(result['inventory']['files']),3)
        self.assertTrue(result['inventory']['root_object_inventory_closed'])
        self.assertFalse(result['inventory']['nested_source_inventory_proven_complete'])
        self.assertTrue(result['cleanup_confirmed'])
        self.assertTrue((self.output/'xml'/'Enums'/'NE_State.xml').is_file())
        self.assertTrue((self.output/'completion.json').is_file())
        creates=[v for v in self.calls() if v[0]=='create']
        self.assertEqual(len(creates),2)
        for command in creates:
            self.assertEqual(command[command.index('--network')+1],'none')
            self.assertIn('--read-only',command)
            self.assertNotIn('--memory',command)
            mounts=[command[i+1] for i,v in enumerate(command) if v=='--mount']
            self.assertTrue(any(v.endswith('target=/input/source.cfe,readonly') for v in mounts))
            self.assertTrue(any(str(self.output/'_native') in v and v.endswith('target=/output') for v in mounts))
        export=creates[-1]
        self.assertIn('--metadata-only',export)
        self.assertNotIn('--index',export)
        self.assertNotIn('--update',export)
        removed={v[-1] for v in self.calls() if v[0]=='rm'}
        self.assertEqual(removed,{v['container_id'] for v in result['container_cleanup']})

    def test_root_closure_excludes_nested_names_and_requires_exact_direct_inventory(self):
        result=self.invoke('root_nested_ok')
        self.assertEqual(result['status'],adapter.STATUS)
        self.assertTrue(result['inventory']['root_object_inventory_closed'])
        self.assertEqual(len(result['inventory']['configuration']['children']),3)
        self.assertEqual(len(result['inventory']['files']),5)
        self.assertEqual(result['inventory']['uuid_declarations'],6)
        shared=[v for v in result['inventory']['definitions'] if v['kind']=='Subsystem' and v['name']=='Shared']
        self.assertEqual({v['path'] for v in shared},
                         {'Subsystems/Shared.xml','Subsystems/Shared/Subsystems/Shared.xml'})
        for mode in ('root_nested_only','root_extra','root_duplicate_definition','root_duplicate_reference'):
            with self.subTest(mode=mode):
                self.output=self.root/('new-'+mode)
                self.expect_failure(mode)

    def test_explicit_851_profile_is_not_runtime_detection(self):
        result=self.invoke(platform='8.5.1')
        self.assertEqual(result['xml_dialect'],'2.21')
        self.assertFalse(result['platform_runtime_used'])

    def test_existing_output_is_untouched_and_engine_never_started(self):
        self.output.mkdir();sentinel=self.output/'sentinel';sentinel.write_bytes(b'keep')
        with self.assertRaises(adapter.ExportError):self.invoke()
        self.assertEqual(sentinel.read_bytes(),b'keep')
        self.assertEqual(self.calls(),[])

    def test_missing_metadata_flag_fails_before_export(self):
        calls=self.expect_failure('no_flag')
        self.assertEqual(sum(v[0]=='create' for v in calls),1)
        self.assertEqual(sum(v[0]=='rm' for v in calls),1)

    def test_nonzero_engine_exit_cannot_publish_completion(self):
        self.expect_failure('exit_failure')

    def test_invalid_json_is_not_success(self):
        self.expect_failure('bad_json')

    def test_xml_must_be_readable_and_dtd_free(self):
        for mode in ('malformed_xml','dtd'):
            with self.subTest(mode=mode):
                self.output=self.root/('new-'+mode);self.expect_failure(mode)

    def test_assets_and_sibling_bsl_are_refused(self):
        for mode in ('asset','outside_xml'):
            with self.subTest(mode=mode):
                self.output=self.root/('new-'+mode);self.expect_failure(mode)

    def test_missing_root_definition_and_duplicate_uuid_are_refused(self):
        for mode in ('missing_object','duplicate_uuid'):
            with self.subTest(mode=mode):
                self.output=self.root/('new-'+mode);self.expect_failure(mode)

    def test_unsupported_metadata_is_failure_not_scoped_success(self):
        self.expect_failure('unsupported')

    def test_report_must_bind_input_scope_dialect_and_count(self):
        for mode in ('missing_scope','wrong_input','wrong_count','wrong_dialect'):
            with self.subTest(mode=mode):
                self.output=self.root/('new-'+mode);self.expect_failure(mode)

    def test_storage_record_binding_rejects_duplicates_swaps_and_mismatched_uuid(self):
        for mode in ('swapped_outputs','wrong_binding','duplicate_output','duplicate_record','not_uuid','key_mismatch','multiple_outputs'):
            with self.subTest(mode=mode):
                self.output=self.root/('new-'+mode);self.expect_failure(mode)

    def test_input_change_prevents_completion(self):
        self.expect_failure('source_changed')
        self.assertFalse(json.loads((self.output/'failure.json').read_text('utf-8'))['input_unchanged'])

    def test_timeout_still_removes_only_owned_container_ids(self):
        with self.assertRaises(adapter.ExportError):self.invoke('timeout',seconds=2)
        self.assertFalse((self.output/'completion.json').exists())
        calls=self.calls()
        self.assertEqual(sum(v[0]=='create' for v in calls),2)
        self.assertEqual(sum(v[0]=='rm' for v in calls),2)
        self.assertFalse(any(v[0] in ('prune','exec','build','pull') for v in calls))

    def test_argparse_requires_explicit_engine_and_supported_profile(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for extra in ([],['--docker-image','sha256:'+'1'*64,'--platform','8.5.2']):
                with self.subTest(extra=extra),self.assertRaises(SystemExit):
                    adapter.parser().parse_args(['--input',str(self.source),'--output',str(self.output)]+extra)


    def test_partial_defaults_require_explicit_operator_flag(self):
        with self.assertRaises(adapter.ExportError):self.invoke('partial_ok')
        self.assertFalse((self.output/'completion.json').exists())

    def test_partial_default_result_has_distinct_status_exit_and_closed_ledger(self):
        result=self.invoke('partial_ok',allow_unresolved_defaults=True)
        self.assertEqual(result['status'],adapter.PARTIAL_STATUS)
        self.assertEqual(result['exit_code'],3)
        self.assertIs(result['strict_success'],False)
        self.assertIs(result['full_metadata'],False)
        self.assertEqual(len(result['inventory']['files']),4)
        self.assertTrue(result['inventory']['root_object_inventory_closed'])
        self.assertTrue(result['inventory']['unresolved_property_inventory_closed'])
        self.assertEqual(len(result['unresolved_default_properties']),1)
        row=result['unresolved_default_properties'][0]
        self.assertEqual(row['xml_path'],'DataProcessors/NE_Import.xml')
        self.assertIs(row['substitution'],False)
        self.assertNotIn('<FillValue', (self.output/'xml'/row['xml_path']).read_text('utf-8'))
        self.assertEqual(json.loads((self.output/'completion.json').read_text('utf-8'))['status'],adapter.PARTIAL_STATUS)
        export=[v for v in self.calls() if v[0]=='create'][-1]
        self.assertIn('--allow-unresolved-defaults',export)

    def test_optin_without_unknowns_retains_ordinary_metadata_result(self):
        result=self.invoke(allow_unresolved_defaults=True)
        self.assertEqual(result['status'],adapter.STATUS)
        self.assertEqual(result['exit_code'],2)
        self.assertNotIn('unresolved_default_properties',result)

    def test_partial_flag_requires_engine_capability_before_export(self):
        with self.assertRaises(adapter.ExportError):self.invoke('partial_no_flag',allow_unresolved_defaults=True)
        self.assertEqual(sum(v[0]=='create' for v in self.calls()),1)
        self.assertFalse((self.output/'completion.json').exists())

    def test_partial_ledger_does_not_hide_other_errors_or_unbound_omissions(self):
        modes=('partial_bad_path','partial_wrong_path','partial_wrong_owner','partial_wrong_attribute',
               'partial_non_uuid','partial_substituted','partial_non_nil','partial_wrong_property',
               'partial_wrong_reason','partial_same_pattern_owner','partial_duplicate','partial_empty_ledger',
               'partial_ordinary_success','partial_extra_error','partial_strict_success','partial_wrong_exit',
               'partial_opaque','partial_field_present')
        for mode in modes:
            with self.subTest(mode=mode):
                self.output=self.root/('new-'+mode)
                with self.assertRaises(adapter.ExportError):self.invoke(mode,allow_unresolved_defaults=True)
                self.assertFalse((self.output/'completion.json').exists())
                self.assertEqual(json.loads((self.output/'failure.json').read_text('utf-8'))['status'],'FAILED')


class AtomicCompletionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='neutral-cfe-completion-')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.marker=self.root/'completion.json'
        self.value={'schema':adapter.SCHEMA,'status':adapter.STATUS,'neutral':True}

    def test_complete_payload_fsynced_before_atomic_publication(self):
        events=[];real_fsync=adapter.os.fsync;real_rename=adapter.rename_noreplace
        def synced(fd):
            self.assertFalse(self.marker.exists());events.append('fsync');return real_fsync(fd)
        def renamed(source,destination):
            self.assertEqual(events,['fsync']);self.assertFalse(destination.exists())
            self.assertEqual(json.loads(source.read_bytes()),self.value)
            events.append('rename');return real_rename(source,destination)
        with mock.patch.object(adapter.os,'fsync',side_effect=synced),mock.patch.object(adapter,'rename_noreplace',side_effect=renamed):
            adapter.publish_completion(self.marker,self.value)
        self.assertEqual(events,['fsync','rename'])
        self.assertEqual(json.loads(self.marker.read_bytes()),self.value)

    def test_partial_write_never_publishes_marker(self):
        original=Path.open
        class PartialWriter:
            def __init__(self,stream):self.stream=stream
            def __enter__(self):return self
            def __exit__(self,*args):self.stream.close()
            def write(self,data):
                self.stream.write(data[:7]);self.stream.flush();raise OSError('injected partial write')
        def opened(path,*args,**kwargs):
            stream=original(path,*args,**kwargs)
            return PartialWriter(stream) if path.name.startswith('.completion-') and args[0]=='xb' else stream
        with mock.patch.object(Path,'open',new=opened),self.assertRaises(OSError):
            adapter.publish_completion(self.marker,self.value)
        self.assertFalse(self.marker.exists())
        self.assertTrue(any(self.root.glob('.completion-*.tmp')))

    def test_fsync_failure_never_publishes_marker(self):
        with mock.patch.object(adapter.os,'fsync',side_effect=OSError('injected fsync')),self.assertRaises(OSError):
            adapter.publish_completion(self.marker,self.value)
        self.assertFalse(self.marker.exists())

    def test_publication_failure_never_publishes_marker(self):
        with mock.patch.object(adapter,'rename_noreplace',side_effect=OSError('injected rename')),self.assertRaises(OSError):
            adapter.publish_completion(self.marker,self.value)
        self.assertFalse(self.marker.exists())

    def test_racing_destination_is_never_overwritten_by_our_marker(self):
        original=adapter.rename_noreplace
        sentinel=b'competing writer; not a completed export'
        def raced(source,destination):
            with destination.open('xb') as stream:stream.write(sentinel)
            return original(source,destination)
        with mock.patch.object(adapter,'rename_noreplace',side_effect=raced),self.assertRaises(OSError):
            adapter.publish_completion(self.marker,self.value)
        self.assertEqual(self.marker.read_bytes(),sentinel)
        with self.assertRaises(ValueError):json.loads(self.marker.read_bytes())


if __name__=='__main__':
    unittest.main()
