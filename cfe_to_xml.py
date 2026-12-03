#!/usr/bin/env python3
"""CFE -> XML definitions with an explicitly selected metadata-only Rust engine.

Python standard library only. Does not locate or invoke the 1C platform, SQL,
scanner or bot. A scoped metadata tree is never claimed to be loadable source.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET

SCHEMA = 'cfe-metadata-xml/v1'
MD = '{http://v8.1c.ru/8.3/MDClasses}'
DUMP = '{http://v8.1c.ru/8.3/xcf/dumpinfo}'
DIALECTS = {'8.3.27': '2.20', '8.5.1': '2.21'}
STATUS = 'CFE_METADATA_EXPORTED_WITH_LIMITATIONS'
PARTIAL_STATUS = 'CFE_METADATA_EXPORTED_WITH_UNRESOLVED_DEFAULTS'
ENGINE_PARTIAL_STATUS = 'PARTIAL_UNRESOLVED_PROPERTIES'
NIL_UUID = '00000000-0000-0000-0000-000000000000'


class ExportError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ExportError(message)


def ordinary(path, directory=False):
    value = Path(path).lstat()
    require(not stat.S_ISLNK(value.st_mode) and not getattr(value, 'st_file_attributes', 0) & 0x400,
            'Ссылки и reparse-пути не допускаются')
    require(stat.S_ISDIR(value.st_mode) if directory else stat.S_ISREG(value.st_mode), 'Неверный тип пути')
    require(directory or value.st_nlink == 1, 'Файл с несколькими жёсткими ссылками не допускается')
    return value


def checked(path, directory=False):
    path = Path(os.path.abspath(path))
    ordinary(path, directory)
    for parent in path.parents:
        ordinary(parent, True)
    return path


def fact(path):
    before = ordinary(path)
    token = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)
    with Path(path).open('rb') as source:
        require(token(os.fstat(source.fileno())) == token(before), 'Файл изменился перед чтением')
        digest = hashlib.file_digest(source, 'sha256').hexdigest()
        require(token(os.fstat(source.fileno())) == token(before), 'Файл изменился во время чтения')
    require(token(ordinary(path)) == token(before), 'Файл изменился после чтения')
    return {'bytes': before.st_size, 'sha256': digest}


def save(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def rename_noreplace(source, destination):
    """Atomic publication, refusing an existing destination even in a race.

    Windows rename already has no-replace semantics. Linux uses the glibc
    renameat2 operation; ordinary POSIX rename would overwrite a racing file.
    No check-then-replacing-rename fallback is permitted.
    """
    if os.name == 'nt':
        os.rename(source, destination)
        return
    require(sys.platform.startswith('linux'), 'Атомарная публикация поддерживается только в Windows/Linux')
    import ctypes
    library = ctypes.CDLL(None, use_errno=True)
    function = getattr(library, 'renameat2', None)
    require(function is not None, 'Нет renameat2; публикация без замены недоступна')
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    function.restype = ctypes.c_int
    if function(-100, os.fsencode(source), -100, os.fsencode(destination), 1) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), str(destination))


def publish_completion(path, value):
    """Write and fsync an exclusive sibling temp, then publish as the last I/O.

    A write/fsync/publication error leaves diagnostics/temp data, never our
    partially written completion.json. The final rename is non-replacing.
    """
    path = Path(path)
    checked(path.parent, True)
    pending = path.parent/('.completion-'+uuid.uuid4().hex+'.tmp')
    payload = (json.dumps(value, ensure_ascii=False, indent=2)+'\n').encode('utf-8')
    with pending.open('xb') as stream:
        require(stream.write(payload) == len(payload), 'Не удалось полностью записать временную квитанцию')
        stream.flush()
        os.fsync(stream.fileno())
    rename_noreplace(pending, path)


def relative_name(name):
    require(isinstance(name, str) and name and not any(c in name for c in ('\\', ':', '\0', '\r', '\n')),
            'Недопустимый относительный путь')
    value = PurePosixPath(name)
    require(not value.is_absolute() and '..' not in value.parts and value.as_posix() == name,
            'Неоднозначный относительный путь')
    return value


def guid(value):
    require(isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', value),
            'Некорректный UUID метаданных')
    return str(uuid.UUID(value))


def process(command, seconds):
    """No shell, inherited stdin or unbounded waiting; Rust is the only engine."""
    try:
        value = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=seconds, check=False)
    except subprocess.TimeoutExpired as error:
        raise ExportError('Превышено время операции; завершение собственного Docker-контейнера проверяется отдельно') from error
    except OSError as error:
        raise ExportError('Не удалось запустить выбранный инструмент') from error
    return value


class LocalEngine:
    def __init__(self, args, source, root, command_prefix=None):
        require(sys.platform.startswith('linux'), 'Локальный ELF поддерживается только в Linux; для Windows выберите Docker')
        self.path = checked(args.engine)
        require(self.path.name == 'ibcmd-rs', 'Ожидается явно выбранный исполняемый файл ibcmd-rs')
        with self.path.open('rb') as stream:
            require(stream.read(4) == b'\x7fELF', 'Локальный конвертер должен быть Linux ELF')
        require(os.access(self.path, os.X_OK), 'Конвертер не имеет права исполнения')
        self.identity = {'backend': 'linux-local', 'path': str(self.path), **fact(self.path)}
        self.source = str(source)
        self.output = str(root/'_native'/'xml')
        self.seconds = args.timeout
        self.command = [str(self.path)]
        self.cleanup_confirmed = True

    def run(self, arguments, phase):
        return process(self.command + arguments, self.seconds)

    def finish(self):
        require(fact(self.path) == {k:self.identity[k] for k in ('bytes', 'sha256')}, 'Исполняемый файл изменился')


class DockerEngine:
    def __init__(self, args, source, root, command_prefix=None):
        require(re.fullmatch(r'sha256:[0-9a-f]{64}', args.docker_image or ''), 'Docker image требуется в виде immutable sha256:<64 hex>')
        binary = PurePosixPath(args.engine_bin)
        require(binary.is_absolute() and '..' not in binary.parts and binary.name == 'ibcmd-rs'
                and re.fullmatch(r'/[A-Za-z0-9_./-]+', args.engine_bin), 'Некорректный путь ibcmd-rs внутри image')
        self.command = list(command_prefix) if command_prefix is not None else [args.docker_cli]
        self.image = args.docker_image
        self.binary = args.engine_bin
        self.source_path = source
        self.root = root
        self.seconds = args.timeout
        self.token = uuid.uuid4().hex
        self.source = '/input/source.cfe'
        self.output = '/output/xml'
        self.cleanup_confirmed = False
        self.closed = []
        value = process(self.command + ['image', 'inspect', '--format', '{{.Id}}', self.image], min(30, self.seconds))
        require(value.returncode == 0 and value.stdout.decode('utf-8').strip() == self.image,
                'Точный Docker image отсутствует локально; скачивание автоматически не выполняется')
        self.identity = {'backend': 'docker', 'image_id': self.image, 'binary': self.binary,
                         'network': 'none', 'input_mount': 'read_only', 'memory_controls': False}

    def run(self, arguments, phase):
        cidfile = self.root/'_engine'/(phase+'.cid')
        labels = {'cfe-metadata-owner': self.token, 'cfe-metadata-phase': phase}
        command = self.command + ['create', '--pull', 'never', '--cidfile', str(cidfile), '--network', 'none',
            '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--label', 'cfe-metadata-owner='+self.token, '--label', 'cfe-metadata-phase='+phase,
            '--mount', 'type=bind,source='+str(self.source_path)+',target=/input/source.cfe,readonly',
            '--mount', 'type=bind,source='+str(self.root/'_native')+',target=/output',
            '--workdir', '/output', '--entrypoint', self.binary, self.image] + arguments
        try:
            created = process(command, min(30, self.seconds))
            require(created.returncode == 0, 'Docker отказал при создании собственного контейнера')
            require(cidfile.exists(), 'Docker не записал идентификатор собственного контейнера')
            cid = cidfile.read_text('ascii').strip()
            require(re.fullmatch('[0-9a-f]{64}', cid), 'Недопустимый CID собственного контейнера')
            inspected = process(self.command + ['inspect', '--format', '{{json .Config.Labels}}', cid], min(30, self.seconds))
            require(inspected.returncode == 0 and all(json.loads(inspected.stdout).get(k) == v for k,v in labels.items()),
                    'CID не связан с текущей операцией')
            return process(self.command + ['start', '--attach', cid], self.seconds)
        finally:
            # The only removable container is the CID file created for this exact
            # invocation, with its independently checked unique ownership label.
            if cidfile.exists():
                ordinary(cidfile)
                cid = cidfile.read_text('ascii').strip()
                require(re.fullmatch('[0-9a-f]{64}', cid), 'Очистка: некорректный собственный CID')
                inspected = process(self.command + ['inspect', '--format', '{{json .Config.Labels}}', cid], min(30, self.seconds))
                require(inspected.returncode == 0 and all(json.loads(inspected.stdout).get(k) == v for k,v in labels.items()),
                        'Очистка: принадлежность контейнера не подтверждена')
                removed = process(self.command + ['rm', '--force', cid], min(30, self.seconds))
                require(removed.returncode == 0, 'Очистка собственного контейнера не подтверждена')
                self.closed.append({'phase': phase, 'container_id': cid, 'removed': True})

    def finish(self):
        require([v['phase'] for v in self.closed] == ['help', 'export'], 'Не подтверждено закрытие обоих собственных контейнеров')
        self.cleanup_confirmed = True


def validate_report(value, engine, dialect, allow_unresolved_defaults=False, engine_exit=0):
    require(isinstance(value, dict) and value.get('schema_version') == 1 and value.get('command') == 'export',
            'Некорректный отчёт экспорта конвертера')
    partial = value.get('metadata_result_status') == ENGINE_PARTIAL_STATUS
    if partial:
        errors = value.get('errors')
        require(allow_unresolved_defaults and engine_exit == 2 and value.get('ok') is False
                and value.get('strict_success') is False and isinstance(errors, list) and len(errors) == 1
                and isinstance(errors[0], dict) and errors[0].get('code') == 'unresolved_default_properties'
                and isinstance(errors[0].get('message'), str) and bool(errors[0]['message']),
                'Частичный результат с неизвестными свойствами не разрешён либо содержит другую ошибку')
    else:
        require(engine_exit == 0 and value.get('ok') is True and value.get('errors') == []
                and value.get('metadata_result_status') is None
                and (value.get('strict_success') is None or value.get('strict_success') is True),
                'Конвертер не подтвердил успешный экспорт')
    require(value.get('input') == engine.source and value.get('output_dir') == engine.output
            and value.get('source_version') == dialect, 'JSON конвертера относится к другому входу/выходу/формату')
    require(value.get('metadata_only') is True, 'Конвертер не подтвердил metadata-only режим')
    scope = value.get('metadata_scope')
    require(isinstance(scope, dict) and scope.get('mode') == 'definitions_only' and scope.get('partial_tree') is True
            and scope.get('module_bodies') == scope.get('resource_bodies') == 'not_decoded_or_emitted'
            and scope.get('packed_payloads_read') is True and scope.get('config_dump_info') in ('omitted', 'partial'),
            'Не подтверждена граница metadata-only декодирования')
    skipped = scope.get('skipped_entries')
    require(isinstance(skipped, list) and all(isinstance(row, dict) and isinstance(row.get('logical_name'), str)
            and type(row.get('packed_bytes')) is int and row['packed_bytes'] >= 0
            and row.get('reason') == 'not_metadata_definition' for row in skipped), 'Нет отчёта о намеренно пропущенных телах')
    exported = value.get('export')
    require(isinstance(exported, dict) and exported.get('output_dir') == engine.output
            and exported.get('source_version') == dialect and type(exported.get('files_written')) is int,
            'Неполный отчёт о файлах')
    storage = exported.get('storage')
    require(isinstance(storage, dict) and isinstance(storage.get('entries'), list), 'Нет отчёта о декодировании метаданных')
    require(all(isinstance(row, dict) for row in storage['entries']), 'Неверный формат записей метаданных')
    counts = Counter(row.get('disposition') for row in storage['entries'])
    require(set(counts) <= {'supported', 'opaque', 'failed'} and all(type(storage.get(k)) is int
            and storage[k] == counts[k] for k in ('supported', 'opaque', 'failed')), 'Несогласованные счётчики метаданных')
    require(storage['failed'] == storage['opaque'] == 0, 'Есть ошибочные или неподдержанные метаданные; неполный результат не принимается')
    bindings = []
    seen_uuids = set()
    seen_paths = set()
    for row in storage['entries']:
        require(isinstance(row, dict), 'Неверный формат записи метаданных')
        logical_uuid = guid(row.get('logical_name'))
        logical_key = guid(row.get('logical_key'))
        require(logical_uuid == logical_key, 'UUID имени и ключа записи CFE различаются; требуется явное картирование')
        require(logical_uuid not in seen_uuids, 'Повторная запись UUID в отчёте конвертера')
        seen_uuids.add(logical_uuid)
        require(isinstance(row.get('outputs'), list) and len(row['outputs']) == 1,
                'Определение метаданных должно быть связано ровно с одним XML-файлом')
        name = row['outputs'][0]
        relative_name(name)
        require(name not in seen_paths, 'Несколько записей CFE ссылаются на один XML-файл')
        seen_paths.add(name)
        bindings.append({'path':name, 'storage_uuid':logical_uuid, 'logical_key':logical_key})
    omissions = validate_unresolved_defaults(scope.get('unresolved_default_properties', []), bindings)
    require(bool(omissions) == partial, 'Статус частичного результата не совпадает со списком неизвестных свойств')
    require(not omissions or allow_unresolved_defaults, 'Неизвестные свойства без явного разрешения')
    scope = dict(scope)
    scope['unresolved_default_properties'] = omissions
    return exported, scope, bindings


def validate_unresolved_defaults(rows, bindings):
    require(isinstance(rows, list), 'Нет структурированного списка неизвестных значений')
    outputs = {row['storage_uuid']:row['path'] for row in bindings}
    unique = set()
    normalized = []
    for row in rows:
        require(isinstance(row, dict) and row.get('property') == 'FillValue'
                and row.get('reason') == 'UNRESOLVED_EMPTY_REFERENCE_OWNER' and row.get('substitution') is False,
                'Недопустимый вид пропущенного свойства')
        owner = guid(row.get('owner_storage_uuid'))
        attribute = guid(row.get('attribute_uuid'))
        unresolved = guid(row.get('unresolved_owner_type_uuid'))
        value = guid(row.get('value_uuid'))
        require(value == NIL_UUID and all(v != NIL_UUID for v in (owner, attribute, unresolved)),
                'Послабление допускается только для пустой ссылки с неизвестным типом')
        require(isinstance(row.get('pattern_type_uuids'), list) and row['pattern_type_uuids'], 'Нет объявленных типов реквизита')
        patterns = [guid(v) for v in row['pattern_type_uuids']]
        require(len(set(patterns)) == len(patterns) and NIL_UUID not in patterns and unresolved not in patterns,
                'Неоднозначные или противоречивые типы пропущенного значения')
        relative_name(row.get('xml_path'))
        require(outputs.get(owner) == row['xml_path'], 'Неизвестное свойство не связано с XML владельца')
        key = (owner, attribute, 'FillValue')
        require(key not in unique, 'Повтор неизвестного свойства')
        unique.add(key)
        normalized.append(dict(row, owner_storage_uuid=owner, attribute_uuid=attribute,
            unresolved_owner_type_uuid=unresolved, value_uuid=value, pattern_type_uuids=patterns))
    return sorted(normalized, key=lambda r:(r['owner_storage_uuid'],r['attribute_uuid'],r['xml_path']))


def audit_xml(tree, dialect, exported, scope, bindings):
    checked(tree, True)
    definitions = []
    facts = {}
    declarations = set()
    config = None
    dump = None
    unresolved = scope.get('unresolved_default_properties', [])
    unresolved_checked = set()
    source_records = {row['path']:row for row in bindings}
    require(len(source_records) == len(bindings), 'Повторная привязка XML к записи CFE')
    for base, directories, files in os.walk(tree, followlinks=False):
        for name in directories:
            ordinary(Path(base)/name, True)
        for name in files:
            path = checked(Path(base)/name)
            relative = path.relative_to(tree).as_posix()
            relative_name(relative)
            require(path.suffix == '.xml', 'Конвертер создал не-XML файл; результат не является metadata-only')
            before = fact(path)
            raw = path.read_bytes()
            require(hashlib.sha256(raw).hexdigest() == before['sha256'], 'XML изменился перед разбором')
            require(b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper(), 'DTD/entities в XML не допускаются')
            try:
                root = ET.fromstring(raw)
            except ET.ParseError as error:
                raise ExportError('Конвертер создал повреждённый XML') from error
            require(root.get('version') == dialect, 'Неожиданная версия XML')
            if relative == 'ConfigDumpInfo.xml':
                require(root.tag == DUMP+'ConfigDumpInfo' and scope['config_dump_info'] == 'partial', 'Неожиданный ConfigDumpInfo')
                dump = {'status': 'partial', 'metadata_records': len(root.findall('.//'+DUMP+'Metadata'))}
            else:
                require(root.tag == MD+'MetaDataObject' and len(root) == 1, 'Выход содержит ресурс/форму вместо XML-описания метаданных')
                obj = root[0]
                require(obj.tag.startswith(MD), 'Неверное пространство имён объекта')
                properties = obj.find(MD+'Properties')
                require(properties is not None, 'Нет свойств объекта')
                object_name = properties.findtext(MD+'Name')
                require(isinstance(object_name, str) and object_name, 'Нет имени объекта')
                identity = guid(obj.get('uuid'))
                require(relative in source_records, 'XML-определение не связано с записью CFE')
                binding = source_records[relative]
                require(binding['storage_uuid'] == identity,
                        'UUID записи CFE отличается от верхнего XML UUID; явное картирование не поддержано')
                kind = obj.tag[len(MD):]
                for omission in (row for row in unresolved if row['xml_path'] == relative):
                    require(kind == 'DataProcessor' and identity == omission['owner_storage_uuid'],
                            'Неизвестный FillValue допускается только в описании соответствующей обработки')
                    matches = [node for node in root.iter() if node.get('uuid') is not None
                               and guid(node.get('uuid')) == omission['attribute_uuid']]
                    require(len(matches) == 1 and matches[0].tag == MD+'Attribute',
                            'Неизвестное свойство не связано с одним реквизитом XML')
                    members = matches[0].findall(MD+'Properties')
                    require(len(members) == 1 and bool(members[0].findtext(MD+'Name')),
                            'Нет однозначных свойств реквизита с неизвестным значением')
                    require(not any(node.tag.rsplit('}',1)[-1] == 'FillValue' for node in members[0]),
                            'Неизвестный FillValue был записан или подставлен')
                    unresolved_checked.add((omission['owner_storage_uuid'],omission['attribute_uuid']))
                definition = {'path': relative, 'kind': kind, 'name': object_name, 'uuid': identity,
                              'storage_uuid':binding['storage_uuid'], 'logical_key':binding['logical_key']}
                definitions.append(definition)
                for node in root.iter():
                    if 'uuid' in node.attrib:
                        declared = guid(node.attrib['uuid'])
                        require(declared not in declarations, 'Повторное объявление UUID в XML')
                        declarations.add(declared)
                if relative == 'Configuration.xml':
                    require(kind == 'Configuration', 'Корневой файл не является Configuration')
                    children = obj.find(MD+'ChildObjects')
                    require(children is not None, 'Нет перечня корневых объектов')
                    refs = []
                    for child in children:
                        require(child.tag.startswith(MD) and not len(child) and isinstance(child.text, str) and child.text,
                                'Неоднозначная ссылка на корневой объект')
                        refs.append({'kind': child.tag[len(MD):], 'name': child.text})
                    require(len({(v['kind'],v['name']) for v in refs}) == len(refs), 'Повторная ссылка на корневой объект')
                    config = definition | {'children': refs}
            require(fact(path) == before, 'XML изменился после разбора')
            facts[relative] = before
    require(config is not None, 'Отсутствует Configuration.xml')
    require(len(facts) == exported['files_written'] and set(source_records) == set(facts)-{'ConfigDumpInfo.xml'},
            'Файлы не соответствуют однозначным привязкам отчёта конвертера')
    require((dump is None) == (scope['config_dump_info'] == 'omitted'), 'Статус ConfigDumpInfo не совпадает с выходом')
    # Canonical Designer paths put a direct configuration object at
    # TypeFolder/Name.xml. Longer paths describe nested metadata; an object
    # there may legitimately share its kind/name with a direct root object.
    objects = Counter((v['kind'],v['name']) for v in definitions
                      if len(PurePosixPath(v['path']).parts) == 2)
    root_refs = Counter((v['kind'],v['name']) for v in config['children'])
    require(objects == root_refs,
            'Состав корневых XML-описаний не совпадает с Configuration.ChildObjects; есть пропуски, лишние объекты или повторы')
    require(len(unresolved_checked) == len(unresolved), 'Не все неизвестные свойства проверены по XML')
    result = {'configuration': config, 'definitions': definitions, 'uuid_declarations': len(declarations),
            'definition_binding_policy':'DIRECT_STORAGE_UUID_EQUALS_TOP_XML_OBJECT_UUID',
            'root_object_inventory_closed': True, 'nested_source_inventory_proven_complete': False,
            'config_dump_info': dump or {'status':'omitted'}, 'files': facts}
    if unresolved:
        result['unresolved_default_properties'] = unresolved
        result['unresolved_property_inventory_closed'] = True
    return result


def produce(args, docker_command=None):
    started = time.monotonic()
    timings = {}
    source = checked(args.input)
    require(source.suffix.lower() == '.cfe', 'Требуется файл расширения .cfe')
    source_before = fact(source)
    timings['input_admission_and_hash'] = time.monotonic()-started
    root = Path(os.path.abspath(args.output))
    require(not root.exists() and not root.is_symlink(), 'Каталог результата уже существует; перезапись запрещена')
    checked(root.parent, True)
    require(not source.is_relative_to(root), 'Выход пересекается со входом')
    dialect = DIALECTS[args.platform]
    root.mkdir(mode=0o700)
    (root/'_engine').mkdir(mode=0o700)
    (root/'_native').mkdir(mode=0o700)
    engine = None
    try:
        tick = time.monotonic()
        engine = (LocalEngine if args.engine else DockerEngine)(args, source, root, docker_command)
        timings['engine_admission'] = time.monotonic()-tick
        tick = time.monotonic()
        help_result = engine.run(['cf', 'export', '--help'], 'help')
        timings['help_and_owned_cleanup'] = time.monotonic()-tick
        (root/'_engine'/'help.stdout').write_bytes(help_result.stdout)
        (root/'_engine'/'help.stderr').write_bytes(help_result.stderr)
        require(help_result.returncode == 0 and re.search(rb'(?m)^\s*--metadata-only(?:\s|$)', help_result.stdout),
                'Выбранный конвертер не поддерживает --metadata-only')
        if args.allow_unresolved_defaults:
            require(re.search(rb'(?m)^\s*--allow-unresolved-defaults(?:\s|$)', help_result.stdout),
                    'Выбранный конвертер не поддерживает явный частичный режим значений')
        require(not list((root/'_native').iterdir()), 'Конвертер создал выход при --help')
        arguments = ['cf','export',engine.source,engine.output,'--metadata-only','--platform',args.platform,
                     '--compression','raw-deflate']
        if args.allow_unresolved_defaults:
            arguments.append('--allow-unresolved-defaults')
        tick = time.monotonic()
        value = engine.run(arguments, 'export')
        timings['native_export_and_owned_cleanup'] = time.monotonic()-tick
        (root/'_engine'/'export.stdout').write_bytes(value.stdout)
        (root/'_engine'/'export.stderr').write_bytes(value.stderr)
        require(value.returncode == 0 or (args.allow_unresolved_defaults and value.returncode == 2),
                'Rust-конвертер завершился с ошибкой; диагностические потоки сохранены')
        require(value.returncode == 0 or not value.stdout.strip(),
                'Частичный результат содержит посторонний stdout; результат не принимается')
        try:
            report = json.loads(value.stdout if value.returncode == 0 else value.stderr)
        except (ValueError, UnicodeError) as error:
            raise ExportError('Конвертер не вернул корректный JSON') from error
        exported, scope, bindings = validate_report(report, engine, dialect, args.allow_unresolved_defaults, value.returncode)
        tick = time.monotonic()
        require([v.name for v in (root/'_native').iterdir()] == ['xml'], 'Конвертер создал посторонние выходы вне XML-каталога')
        inventory = audit_xml(root/'_native'/'xml', dialect, exported, scope, bindings)
        timings['xml_hash_parse_and_inventory'] = time.monotonic()-tick
        tick = time.monotonic()
        engine.finish()
        source_after = fact(source)
        require(source_after == source_before, 'Исходный CFE изменился; результат не принимается')
        (root/'_native'/'xml').rename(root/'xml')
        for relative, expected in inventory['files'].items():
            require(fact(checked(root/'xml'/relative_name(relative))) == expected, 'XML изменился при завершении результата')
        timings['engine_input_and_xml_final_readback'] = time.monotonic()-tick
        save(root/'engine-report.json', report)
        result = {'schema':SCHEMA, 'status':STATUS, 'exit_code':2,
            'input':{'path':str(source),'before':source_before,'after':source_after,'unchanged':True},
            'engine':engine.identity, 'engine_arguments':arguments, 'platform_profile':args.platform,
            'xml_dialect':dialect, 'platform_runtime_used':False, 'database_used':False,
            'metadata_only':True, 'module_and_resource_bodies_decoded_or_emitted':False,
            'packed_input_payloads_read':True, 'intentional_skipped_entries':len(scope['skipped_entries']),
            'unsupported_metadata_entries':0, 'inventory':inventory,
            'cleanup_confirmed':engine.cleanup_confirmed, 'container_cleanup':getattr(engine,'closed',[]),
            'seconds':time.monotonic()-started, 'timings_seconds':timings,
            'limitations':['Только XML-описания метаданных; BSL и тела ресурсов намеренно исключены.',
                'Это частичное дерево, не полная выгрузка для обратной загрузки расширения.',
                'ConfigDumpInfo отсутствует либо частичный; completeness загрузки не заявляется.',
                'Проверен состав корневых объектов; полнота всех вложенных определений относительно CFE не доказана.',
                'Поддержана прямая привязка UUID записи к верхнему XML UUID; иные картирования отклоняются. InternalInfo UUID для этой привязки не используется.',
                'Профиль XML выбран явно; версия установленной 1С и совместимость из него не выводятся.',
                'XML 2.22 и runtime-эквивалентность отсутствующих свойств не квалифицированы.']}
        unresolved = scope['unresolved_default_properties']
        if unresolved:
            result.update(status=PARTIAL_STATUS, exit_code=3, strict_success=False, full_metadata=False,
                          metadata_result_status=ENGINE_PARTIAL_STATUS, unresolved_properties_status='UNKNOWN',
                          unknown_default_properties_count=len(unresolved),
                          unresolved_default_properties=unresolved, allow_unresolved_defaults=True)
            result['limitations'].append('Частичный результат: перечисленные FillValue не разрешены и не записаны; их эквивалентность не подтверждена.')
        publish_completion(root/'completion.json', result)
        return result
    except Exception as error:
        # Do not publish a success marker. Preserve evidence and owned output for
        # diagnosis; no input cleanup, recursive delete or foreign process action.
        failure = {'schema':SCHEMA,'status':'FAILED','completion_published':False,
                   'error_type':type(error).__name__, 'seconds':time.monotonic()-started,'timings_seconds':timings,
                   'reason':str(error) if isinstance(error,ExportError) else 'Ошибка файловой системы или формата данных',
                   'cleanup_confirmed':getattr(engine,'cleanup_confirmed',False),
                   'container_cleanup':getattr(engine,'closed',[])}
        try:
            failure['input_unchanged'] = fact(source) == source_before
        except (OSError, ExportError):
            failure['input_unchanged'] = None
        save(root/'failure.json', failure)
        raise


def parser():
    value = argparse.ArgumentParser(description='CFE → только XML-описания метаданных без платформы 1С; требуется отдельный metadata-only Rust engine.')
    value.add_argument('--input', required=True, help='Исходное расширение .cfe, только для чтения')
    value.add_argument('--output', required=True, help='Новый отсутствующий каталог результата; родитель должен существовать')
    engines = value.add_mutually_exclusive_group(required=True)
    engines.add_argument('--docker-image', help='Уже установленный converter image: sha256:<64 hex>')
    engines.add_argument('--engine', help='Явный Linux ELF ibcmd-rs с поддержкой --metadata-only')
    value.add_argument('--engine-bin', default='/engine/ibcmd-rs', help='Путь ibcmd-rs внутри Docker image')
    value.add_argument('--docker-cli', default='docker', help='Docker CLI')
    value.add_argument('--platform', choices=tuple(DIALECTS), default='8.3.27', help='Явный профиль XML; по умолчанию 8.3.27, без определения установленной 1С')
    value.add_argument('--allow-unresolved-defaults', action='store_true',
                       help='Явно разрешить частичный результат с перечисленными неизвестными пустыми FillValue; код 3, не строгий экспорт')
    value.add_argument('--timeout', type=int, default=300, help='Максимальное время одного вызова движка в секундах; не прогноз длительности')
    return value


def main(argv=None):
    args = parser().parse_args(argv)
    if args.timeout <= 0:
        parser().error('--timeout должен быть положительным')
    try:
        result = produce(args)
    except (ExportError, OSError, ValueError) as error:
        reason = str(error) if isinstance(error, ExportError) else 'Ошибка файловой системы или формата данных; успешный результат не опубликован'
        print(json.dumps({'schema':SCHEMA,'status':'FAILED','reason':reason},ensure_ascii=False),file=sys.stderr)
        return 1
    try:
        print(json.dumps({'schema':SCHEMA,'status':result['status'],'completion':str(Path(args.output)/'completion.json'),
                          'metadata_files':len(result['inventory']['files']),'seconds':result['seconds']},ensure_ascii=False))
    except BrokenPipeError:
        pass
    return result['exit_code']


if __name__ == '__main__':
    raise SystemExit(main())
