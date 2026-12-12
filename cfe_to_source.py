#!/usr/bin/env python3
"""Export CFE source for static analysis with an explicitly selected ibcmd-rs."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat

# Load by path for callers that run the launcher with Python -I.
helper_path = Path(__file__).resolve().with_name('cfe_to_xml.py')
helper_spec = importlib.util.spec_from_file_location('_1cdb2src_cfe_helpers', helper_path)
helpers = importlib.util.module_from_spec(helper_spec)
helper_spec.loader.exec_module(helpers)
DIALECTS, MD = helpers.DIALECTS, helpers.MD
DockerEngine, LocalEngine, ExportError = helpers.DockerEngine, helpers.LocalEngine, helpers.ExportError
checked, fact, guid, ordinary = helpers.checked, helpers.fact, helpers.guid, helpers.ordinary
require, save, relative_name = helpers.require, helpers.save, helpers.relative_name
publish_completion, rename_noreplace = helpers.publish_completion, helpers.rename_noreplace

class NoSourcesError(ExportError):
    """Validated, complete extension with no usable BSL modules."""
    code = 'no_sources'


SCHEMA = '1cdb2src-cfe-analysis-source/v1'
SERVICE_MESSAGE = 'no legacy family decoder recognized this storage entry'
SERVICE_ROWS = {'configinfo', 'version', 'versions'}
DCS_REFUSAL = re.compile(
    r'failed to normalize native data-composition source asset ([^\r\n]+): '
    r'\[error dcs\.settings-canonicalize\.transliterate unsupported\] '
    r'\[error dcs\.settings-canonicalize\.transliterate unsupported\] settings variant [0-9]+: '
    r'no typed cohort described the document and the storage-to-source transliteration could not account for its bytes'
)


def dcs_limitation(name, note):
    """Recognize only the typed refusal for a DCS body, never a BSL row."""
    match = DCS_REFUSAL.fullmatch(note or '')
    require(name.endswith('.0') and match is not None, 'Ошибку записи CFE нельзя принять как пропуск шаблона СКД')
    guid(name[:-2])
    path = relative_name(match[1])
    require(len(path.parts) >= 6 and path.parts[-4] == 'Templates' and path.parts[-2:] == ('Ext', 'Template.xml'),
            'Ошибка СКД не относится к XML-телу макета')
    return {'kind':'unsupported_dcs_template_body', 'storage_entry':name, 'path':path.as_posix(), 'message':note}


def validate_export(report, engine, dialect, engine_exit):
    require(isinstance(report, dict) and report.get('schema_version') == 1 and report.get('command') == 'export'
            and report.get('metadata_only', False) is False and 'metadata_scope' not in report
            and 'update' not in report, 'Некорректный отчёт полной выгрузки')
    require(report.get('input') == engine.source and report.get('output_dir') == engine.output
            and report.get('source_version') == dialect, 'Отчёт конвертера относится к другому входу, выходу или профилю')
    require(report.get('profile') == {'id':'storage:cf-cli', 'compression':'raw-deflate',
            'compression_source':'explicit_cli_contract'}, 'Не подтверждён профиль чтения CFE')
    exported = report.get('export')
    require(isinstance(exported, dict) and exported.get('output_dir') == engine.output
            and exported.get('source_version') == dialect and type(exported.get('files_written')) is int,
            'Нет полного отчёта об экспортированных файлах')
    storage = exported.get('storage')
    require(isinstance(storage, dict) and storage.get('schema_version') == 1 and isinstance(storage.get('entries'), list),
            'Нет отчёта о записях CFE')
    entries = storage['entries']
    require(all(isinstance(row, dict) for row in entries), 'Неоднозначные записи CFE')
    counts = Counter(row.get('disposition') for row in entries)
    require(set(counts) <= {'supported', 'opaque', 'failed'}
            and all(type(storage.get(key)) is int and storage[key] == counts[key]
                    for key in ('supported', 'opaque', 'failed'))
            and storage.get('logical_entries') == storage.get('physical_entries') == len(entries),
            'Ошибки экспорта или несогласованные счётчики записей CFE')
    failed = counts['failed']
    expected_errors = [{'code':'entry_export_failed', 'message':f'{failed} CF storage entries could not be exported'}] if failed else []
    require(engine_exit == (2 if failed else 0) and report.get('ok') is (not failed)
            and report.get('errors') == expected_errors, 'Конвертер сообщает другую ошибку экспорта')
    names = set()
    outputs = {}
    service = []
    limitations = []
    for row in entries:
        name = row.get('logical_name')
        paths = row.get('outputs')
        disposition = row['disposition']
        note = row.get('message')
        require(isinstance(name, str) and name and row.get('logical_key') == name and name.casefold() not in names
                and row.get('part_count') == 1 and type(row.get('packed_bytes')) is int and row['packed_bytes'] >= 0
                and isinstance(paths, list) and bool(paths) == (disposition == 'supported')
                and (note is None if 'message' not in row else isinstance(note, str) and bool(note)),
                'Неполная или повторная запись отчёта CFE')
        names.add(name.casefold())
        for path in paths:
            relative_name(path)
            require(path not in outputs, 'Неоднозначная принадлежность файла записи CFE')
            outputs[path] = name
        if disposition == 'failed':
            limitations.append(dcs_limitation(name, note))
        elif name in SERVICE_ROWS and disposition == 'opaque' and note == SERVICE_MESSAGE:
            service.append(name)
        elif disposition == 'opaque' or note:
            kind = 'opaque_storage_entry' if disposition == 'opaque' else 'storage_entry_diagnostic'
            require(note, 'Для непрочитанной записи отсутствует диагностика')
            limitations.append({'kind':kind, 'storage_entry':name, 'message':note})
    require('configinfo' in names and 'root' not in names and 'Configuration.xml' in outputs,
            'Содержимое архива не подтверждено как конфигурация расширения')
    guid(outputs['Configuration.xml'])
    return exported['files_written'], outputs, sorted(service), limitations


def parse_xml(path, expected):
    """Stream-parse an XML file while rejecting document type declarations."""
    def reject_doctype(*args):
        raise ExportError('XML содержит недопустимый DTD')

    reader = expat.ParserCreate(namespace_separator='}')
    reader.StartDoctypeDeclHandler = reject_doctype
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while payload := stream.read(1024 * 1024):
            digest.update(payload)
            reader.Parse(payload, False)
        reader.Parse(b'', True)
    require(digest.hexdigest() == expected['sha256'], 'XML изменился во время разбора')


def verify_configuration(path, expected, storage_uuid, dialect):
    payload = path.read_bytes()
    require(hashlib.sha256(payload).hexdigest() == expected['sha256'], 'Configuration.xml изменился при проверке')
    envelope = ET.fromstring(payload)
    require(envelope.tag == MD+'MetaDataObject' and envelope.get('version') == dialect and len(envelope) == 1
            and envelope[0].tag == MD+'Configuration', 'Неверный корневой XML расширения')
    config = envelope[0]
    identity = guid(config.get('uuid'))
    properties = config.findall(MD+'Properties')
    require(identity == guid(storage_uuid) and len(properties) == 1, 'UUID корня не связан с экспортированной записью CFE')
    fields = properties[0]
    name = fields.findtext(MD+'Name')
    purpose = fields.findtext(MD+'ConfigurationExtensionPurpose')
    require(bool(name and name.strip()) and fields.findtext(MD+'ObjectBelonging') == 'Adopted'
            and purpose in {'Patch', 'Customization', 'AddOn'}
            and fields.find(MD+'NamePrefix') is not None and fields.find(MD+'ConfigurationExtensionCompatibilityMode') is not None,
            'В XML не подтверждены свойства расширения')
    return {'name':name, 'uuid':identity, 'purpose':purpose}


def verify_dcs_omissions(tree, files, outputs, limitations):
    seen = set()
    for entry in limitations:
        if entry['kind'] != 'unsupported_dcs_template_body':
            continue
        name = entry['path']
        descriptor = name.removesuffix('/Ext/Template.xml')+'.xml'
        identity = entry['storage_entry'].removesuffix('.0')
        require(name not in seen and name not in files and outputs.get(descriptor) == identity,
                'Пропущенное тело СКД не связано с одним выгруженным XML-описанием макета')
        payload = (tree/relative_name(descriptor)).read_bytes()
        require(hashlib.sha256(payload).hexdigest() == files[descriptor]['sha256'], 'XML-описание макета изменилось')
        envelope = ET.fromstring(payload)
        require(envelope.tag == MD+'MetaDataObject' and len(envelope) == 1 and envelope[0].tag == MD+'Template'
                and guid(envelope[0].get('uuid')) == guid(identity)
                and envelope[0].findtext(MD+'Properties/'+MD+'TemplateType') == 'DataCompositionSchema',
                'Пропуск не подтверждён как XML-тело схемы компоновки данных')
        seen.add(name)


def inventory(tree, outputs, dialect, expected_count):
    checked(tree, True)
    files = {}
    folded = set()
    bsl = 0
    nonempty_bsl = 0
    for base, directories, names in os.walk(tree, followlinks=False):
        for name in directories:
            ordinary(Path(base)/name, True)
        for name in sorted(names):
            path = checked(Path(base)/name)
            relative = path.relative_to(tree).as_posix()
            relative_name(relative)
            require(relative.casefold() not in folded, 'Конфликт имён файлов при переносе между ОС')
            folded.add(relative.casefold())
            file_fact = fact(path)
            files[relative] = file_fact
            if path.suffix.lower() == '.xml':
                parse_xml(path, file_fact)
            if path.suffix.lower() == '.bsl':
                # The form reader can emit the module as a sidecar of Form.xml.
                form_owner = relative.removesuffix('/Form/Module.bsl')+'/Form.xml'
                require(relative in outputs or (relative.endswith('/Ext/Form/Module.bsl') and form_owner in outputs),
                        'Файл BSL не связан с записью CFE в отчёте конвертера')
                payload = path.read_bytes()
                require(hashlib.sha256(payload).hexdigest() == file_fact['sha256'] and b'\0' not in payload,
                        'Повреждённые или изменившиеся исходники BSL')
                bsl += 1
                nonempty_bsl += bool(payload.decode('utf-8-sig').strip())
    require(len(files) == expected_count and outputs.keys() <= files.keys(), 'Набор файлов не сходится с отчётом конвертера')
    config = verify_configuration(tree/'Configuration.xml', files['Configuration.xml'], outputs['Configuration.xml'], dialect)
    return dict(sorted(files.items())), config, bsl, nonempty_bsl


def verify_published_tree(tree, expected):
    seen = set()
    checked(tree, True)
    for base, directories, names in os.walk(tree, followlinks=False):
        for name in directories:
            ordinary(Path(base)/name, True)
        for name in names:
            path = checked(Path(base)/name)
            relative = path.relative_to(tree).as_posix()
            require(relative in expected and fact(path) == expected[relative], 'Файл изменился при публикации выгрузки')
            seen.add(relative)
    require(seen == expected.keys(), 'Набор файлов изменился при публикации выгрузки')


def stage_analysis_files(native_tree, staging, files):
    staging.mkdir(mode=0o700)
    selected = {}
    for relative, file_fact in files.items():
        name = relative_name(relative)
        if name.suffix.lower() not in {'.xml', '.bsl'}:
            continue
        output = staging/name
        output.parent.mkdir(parents=True, exist_ok=True)
        with checked(native_tree/name).open('rb') as stream, output.open('xb') as target:
            shutil.copyfileobj(stream, target, length=1024 * 1024)
        selected[relative] = file_fact
    return selected


def produce(args, docker_command=None):
    start = time.monotonic()
    owner = args.operation_owner
    require(owner is None or re.fullmatch('[0-9a-f]{32}', owner), 'Некорректный идентификатор владельца операции')
    source = checked(args.input)
    require(source.suffix.lower() == '.cfe', 'Ожидается файл с расширением .cfe')
    source_before = fact(source)
    dialect = DIALECTS[args.platform]
    root = Path(os.path.abspath(args.output))
    checked(root.parent, True)
    if not args.engine:
        require(not any(c in str(path) for path in (source, root) for c in ',\r\n"'),
                'Пути к CFE и результату содержат недопустимые символы для Docker mount')
        if docker_command is None:
            require(os.name == 'nt' or sys.platform.startswith('linux'), 'Локальный Docker поддерживается в Windows и Linux')
            endpoint = 'npipe:////./pipe/dockerDesktopLinuxEngine' if os.name == 'nt' else 'unix:///var/run/docker.sock'
            docker_command = [args.docker_cli, '--host', endpoint]
    root.mkdir(mode=0o700)
    diagnostics = root/'_engine'
    diagnostics.mkdir(mode=0o700)
    native = root/'_native'
    native.mkdir(mode=0o700)
    engine = None
    timings = {'input_admission_and_hash':time.monotonic()-start}
    try:
        tick = time.monotonic()
        engine = (LocalEngine if args.engine else DockerEngine)(args, source, root, docker_command)
        if not args.engine and owner is not None:
            engine.token = owner
        timings['engine_admission'] = time.monotonic()-tick
        tick = time.monotonic()
        help_result = engine.run(['cf', 'export', '--help'], 'help')
        (diagnostics/'help.stdout').write_bytes(help_result.stdout)
        (diagnostics/'help.stderr').write_bytes(help_result.stderr)
        require(help_result.returncode == 0 and b'--platform' in help_result.stdout and not list(native.iterdir()),
                'Выбранный конвертер не поддерживает этот режим cf export')
        timings['help_and_owned_cleanup'] = time.monotonic()-tick
        tick = time.monotonic()
        arguments = ['cf', 'export', engine.source, engine.output, '--platform', args.platform, '--compression', 'raw-deflate']
        result = engine.run(arguments, 'export')
        (diagnostics/'export.stdout').write_bytes(result.stdout)
        (diagnostics/'export.stderr').write_bytes(result.stderr)
        engine.finish()
        timings['native_export_and_owned_cleanup'] = time.monotonic()-tick
        if args.allow_partial and result.returncode == 2 and not result.stdout.strip():
            report_stream = 'stderr'
        else:
            require(result.returncode == 0 and not result.stderr.strip(),
                    'Ошибка полной выгрузки ibcmd-rs; подробности в _engine/export.stderr')
            report_stream = 'stdout'
        report_bytes = getattr(result, report_stream)
        count, outputs, service, limitations = validate_export(json.loads(report_bytes), engine, dialect, result.returncode)
        require([item.name for item in native.iterdir()] == ['xml'], 'Посторонние файлы за пределами XML-дерева')
        tick = time.monotonic()
        native_files, config, bsl, nonempty_bsl = inventory(native/'xml', outputs, dialect, count)
        verify_dcs_omissions(native/'xml', native_files, outputs, limitations)
        if 'ConfigDumpInfo.xml' not in native_files:
            limitations.append({'kind':'missing_config_dump_info', 'message':'Конвертер не создал ConfigDumpInfo.xml.'})
        if not nonempty_bsl:
            require(not limitations and result.returncode == 0,
                    'В неполной выгрузке нет доступных для анализа модулей BSL')
            require(fact(source) == source_before, 'Входной CFE изменился во время выгрузки')
            raise NoSourcesError('В проверенном расширении нет непустых модулей BSL для анализа')
        require(not limitations or args.allow_partial,
                'Есть непрочитанные записи или диагностические ограничения; используйте --allow-partial для анализа доступных исходников')
        timings['source_inventory'] = time.monotonic()-tick
        tick = time.monotonic()
        staged = root/'_source'
        files = stage_analysis_files(native/'xml', staged, native_files)
        save(root/'engine-output.json', native_files)
        rename_noreplace(staged, root/'xml')
        verify_published_tree(root/'xml', files)
        require(fact(source) == source_before, 'Входной CFE изменился во время выгрузки')
        timings['final_readback'] = time.monotonic()-tick
        receipt = {'schema':SCHEMA, 'input':source_before, 'files':files, 'configuration':config,
                   'bsl_files':bsl, 'coverage':'partial' if limitations else 'complete', 'limitations':limitations,
                   'engine':engine.identity, 'engine_report':fact(diagnostics/f'export.{report_stream}'),
                   'engine_report_stream':report_stream, 'native_engine_exit_code':result.returncode,
                   'engine_output_manifest':fact(root/'engine-output.json'), 'engine_files':len(native_files),
                   'non_analysis_files':len(native_files)-len(files),
                   'storage_control_rows_not_emitted':service, 'platform_runtime_used':False,
                   'cleanup_confirmed':engine.cleanup_confirmed, 'xml_dialect':dialect,
                   'operation_owner':getattr(engine, 'token', None), 'container_cleanup':getattr(engine, 'closed', []),
                   'status':'READY_FOR_ANALYSIS', 'seconds':time.monotonic()-start, 'timings_seconds':timings}
        publish_completion(root/'completion.json', receipt)
        return receipt
    except Exception as error:
        save(root/'failure.json', {'schema':SCHEMA, 'status':'FAILED', 'completion_published':False,
            **({'code':error.code} if isinstance(error, NoSourcesError) else {}),
            'error_type':type(error).__name__, 'reason':str(error) if isinstance(error, ExportError) else
            'Ошибка файловой системы или формата данных', 'seconds':time.monotonic()-start, 'timings_seconds':timings,
            'cleanup_confirmed':getattr(engine, 'cleanup_confirmed', False)})
        raise


def parser():
    value = argparse.ArgumentParser(description='Выгрузка XML и доступного BSL из CFE для статического анализа без платформы 1С.')
    value.add_argument('--input', required=True, help='Исходное расширение .cfe, только для чтения')
    value.add_argument('--output', required=True, help='Новый каталог результата; родитель должен существовать')
    engines = value.add_mutually_exclusive_group(required=True)
    engines.add_argument('--docker-image', help='Локально установленный образ конвертера sha256:<64 hex>')
    engines.add_argument('--engine', help='Исполняемый Linux ELF ibcmd-rs')
    value.add_argument('--engine-bin', default='/engine/ibcmd-rs', help='Путь ibcmd-rs внутри образа')
    value.add_argument('--docker-cli', default='docker', help='Docker CLI')
    value.add_argument('--platform', choices=tuple(DIALECTS), default='8.3.27', help='Запрашиваемый профиль XML')
    value.add_argument('--timeout', type=int, default=300, help='Лимит одного вызова конвертера в секундах')
    value.add_argument('--allow-partial', action='store_true', help='Принять явно перечисленные диагностические ограничения при наличии BSL')
    value.add_argument('--operation-owner', help='Уникальные 32 строчные шестнадцатеричные цифры для контроля контейнеров')
    return value


def main(argv=None):
    command = parser()
    args = command.parse_args(argv)
    if args.timeout <= 0:
        command.error('--timeout должен быть положительным')
    try:
        receipt = produce(args)
    except NoSourcesError as error:
        print(json.dumps({'schema':SCHEMA, 'status':'FAILED', 'code':error.code, 'reason':str(error)},
                         ensure_ascii=True), file=sys.stderr)
        return 3
    except (ExportError, OSError, ValueError, expat.ExpatError, ET.ParseError) as error:
        reason = str(error) if isinstance(error, ExportError) else 'Ошибка файловой системы или формата данных'
        print(json.dumps({'schema':SCHEMA, 'status':'FAILED', 'reason':reason}, ensure_ascii=True), file=sys.stderr)
        return 1
    try:
        print(json.dumps({'schema':SCHEMA, 'status':receipt['status'], 'bsl_files':receipt['bsl_files'],
                          'coverage':receipt['coverage'], 'seconds':receipt['seconds']}, ensure_ascii=True))
    except BrokenPipeError:
        pass
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
