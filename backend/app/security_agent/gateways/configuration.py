"""Project declarations only: no manifest execution, command bodies or secret values."""
import json
from pathlib import PurePosixPath
import re
import tomllib
from urllib.parse import urlsplit
from xml.etree import ElementTree

from billiard.exceptions import SoftTimeLimitExceeded

from ..artifacts.contract_loader import load_yaml

DEPENDENCY_NAMES={'requirements.txt','requirements-dev.txt','pyproject.toml','pom.xml','build.gradle','build.gradle.kts','go.mod','package.json','Cargo.toml'}
BUILD_NAMES={'CMakeLists.txt','Makefile','makefile','meson.build','settings.gradle','settings.gradle.kts','setup.cfg','setup.py','build.xml'}
MAX_CONFIG_BYTES=64000
SAFE_KEYS={'host','port','listen','bind','debug','socket','unix_socket','pipe','pipe_name','named_pipe','management.server.port','server.port','server.address','metrics','network_mode','privileged','user','image','hostNetwork','runAsUser','runAsNonRoot','readOnlyRootFilesystem','allowPrivilegeEscalation'}
SENSITIVE=re.compile(r'password|passwd|secret|token|credential|private.?key|api.?key',re.I)


def category(path):
    p=PurePosixPath(path);name=p.name
    if '.git' in p.parts:return 'git_internal'
    if any(x in {'vendor','third_party','node_modules','site-packages'} for x in p.parts):return 'third_party'
    if any(x in {'generated','target','dist','build','__pycache__'} for x in p.parts):return 'generated'
    if name in DEPENDENCY_NAMES or re.fullmatch(r'requirements[^/]*\.txt',name):return 'dependency'
    if name in BUILD_NAMES:return 'build'
    if name.startswith('Dockerfile') or name.startswith(('compose','docker-compose')) and p.suffix in {'.yml','.yaml'}:return 'deployment'
    if p.suffix.lower() in {'.yaml','.yml','.properties','.conf','.ini','.env'} or name.startswith('.env'):return 'configuration'
    if p.suffix.lower() in {'.proto','.graphql','.gql','.idl'}:return 'protocol'
    if p.suffix.lower() in {'.md','.rst','.txt'}:return 'documentation'
    if 'test' in p.parts or 'tests' in p.parts or name.startswith('test_') or name.endswith(('_test.go','Test.java')):return 'test'
    return 'source' if p.suffix.lower() in {'.py','.java','.c','.cc','.cpp','.cxx','.h','.hpp','.hh','.hxx','.go'} else 'other'


def safe_value(key,value):
    if SENSITIVE.search(key):return '[REDACTED]'
    if isinstance(value,(bool,int,float)) or value is None:return value
    text=str(value)
    if '://' in text:
        try:
            u=urlsplit(text)
            return f'{u.scheme}://{u.hostname or "<unknown>"}'+(f':{u.port}' if u.port else '')
        except ValueError:return '<invalid-url>'
    return text[:240]


def configuration(path,raw):
    name=PurePosixPath(path).name;kind=category(path)
    if kind not in {'dependency','build','configuration','deployment','protocol'}:return [],'not_applicable'
    if len(raw)>MAX_CONFIG_BYTES:return [],'configuration_size_limit'
    try:text=raw.decode('utf-8')
    except UnicodeError:return [],'configuration_encoding_unsupported'
    rows=[]
    def add(kind,line=None,**data):rows.append({'kind':kind,'line':line,'data':data})
    def dependency(package,version='',line=None):
        if isinstance(package,str) and re.fullmatch(r'[A-Za-z0-9_.@/+:-]{1,200}',package):
            add('dependency',line,package=package,version=safe_value('version',version))
    try:
        if name=='pyproject.toml':
            document=tomllib.loads(text)
            for value in document.get('project',{}).get('dependencies',[]):
                match=re.match(r'([\w.-]+)\s*(.*)',value)
                if match:dependency(*match.groups())
            for value in document.get('build-system',{}).get('requires',[]):dependency(re.split(r'[<>=!~;\[]',value)[0])
            add('build',build_system='Python packaging',declared_name=document.get('project',{}).get('name','unknown'))
        elif name.startswith('requirements') and name.endswith('.txt'):
            for line,value in enumerate(text.splitlines(),1):
                match=re.fullmatch(r'\s*([\w.-]+)(?:\[[\w,.-]+\])?\s*([<>=!~][^#;\s]+)?\s*(?:[;#].*)?',value)
                if match:dependency(match[1],match[2] or '',line)
        elif name=='package.json':
            document=json.loads(text)
            for section in ('dependencies','devDependencies','peerDependencies'):
                for package,version in document.get(section,{}).items():dependency(package,version)
            add('build',build_system='npm',declared_name=document.get('name','unknown'))
        elif name=='pom.xml':
            if re.search(r'<!DOCTYPE|<!ENTITY',text,re.I):return [],'xml_entities_denied'
            root=ElementTree.fromstring(text)
            for item in root.iter():
                if item.tag.rsplit('}',1)[-1]=='dependency':
                    values={c.tag.rsplit('}',1)[-1]:c.text or '' for c in item}
                    dependency(values.get('groupId','')+':'+values.get('artifactId',''),values.get('version',''))
                elif item.tag.rsplit('}',1)[-1]=='module' and item.text:add('build',build_system='Maven module',module=item.text[:240])
            add('build',build_system='Maven')
        elif name in {'build.gradle','build.gradle.kts'}:
            for match in re.finditer(r'''(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([\w.-]+:[\w.-]+)(?::([^'"\s]+))?['"]''',text):
                dependency(match[1],match[2] or '',text[:match.start()].count('\n')+1)
            add('build',build_system='Gradle',limitation='仅解析字面量依赖，不执行 Gradle DSL')
        elif name=='go.mod':
            for line,value in enumerate(text.splitlines(),1):
                match=re.fullmatch(r'\s*(?:require\s+)?([\w.-]+(?:/[\w.-]+)+)\s+(v[\w.+-]+)(?:\s*//.*)?',value)
                if match:dependency(match[1],match[2],line)
            add('build',build_system='Go modules')
        elif name in BUILD_NAMES:
            system='CMake' if name=='CMakeLists.txt' else 'Meson' if name=='meson.build' else 'Make' if name.lower()=='makefile' else name
            add('build',build_system=system,limitation='不执行构建文件，不返回命令或嵌入脚本')
            for match in re.finditer(r'(?:find_package|dependency)\s*\(\s*[\'"]?([A-Za-z0-9_.+-]+)',text):dependency(match[1],line=text[:match.start()].count('\n')+1)
        elif name.startswith('Dockerfile'):
            for line,value in enumerate(text.splitlines(),1):
                match=re.match(r'\s*(FROM|USER|EXPOSE)\s+(.+)',value,re.I)
                if match:add('deployment',line,setting=match[1].lower(),value=safe_value(match[1],match[2]))
        elif PurePosixPath(path).suffix in {'.yaml','.yml'}:
            # Strict safe YAML, bounded input. Select known fields, never return whole documents.
            documents=re.split(r'^---\s*$',text,flags=re.M)
            for part in documents:
                document=load_yaml(part) if part.strip() else {}
                def walk(value,keys=()):
                    if len(keys)>30:raise ValueError('configuration nesting limit')
                    if isinstance(value,dict):
                        for key,item in value.items():
                            key=str(key)
                            if key in SAFE_KEYS and not isinstance(item,(dict,list)):add('deployment',setting='.'.join((*keys,key)),value=safe_value(key,item))
                            elif key in {'ports','expose','containerPort','hostPort','hostPath'}:
                                entries=item if isinstance(item,list) else [item]
                                for entry in entries:
                                    if isinstance(entry,(str,int)):add('deployment',setting='.'.join((*keys,key)),value=safe_value(key,entry))
                            elif key=='environment' or key=='env':
                                entries=item.keys() if isinstance(item,dict) else [x.get('name','unknown') if isinstance(x,dict) else str(x).split('=',1)[0] for x in item] if isinstance(item,list) else []
                                for env in entries:add('deployment',setting='environment_variable',name=str(env)[:160],value='[VALUE_NOT_READ]')
                            if isinstance(item,(dict,list)) and key not in {'environment','env','data','stringData','command','args','entrypoint'}:walk(item,(*keys,key))
                    elif isinstance(value,list):
                        for index,item in enumerate(value):walk(item,(*keys,str(index)))
                walk(document)
        elif kind=='configuration':
            for line,value in enumerate(text.splitlines(),1):
                match=re.match(r'\s*([\w.-]+)\s*[=:]\s*(.*?)\s*$',value)
                if match:
                    key=match[1]
                    if key.lower() in SAFE_KEYS or key.lower().endswith(('.port','.host','.address','.url','.debug')):
                        add('deployment',line,setting=key,value=safe_value(key,match[2]))
                    elif SENSITIVE.search(key):add('deployment',line,setting='credential_declaration',name=key,value='[REDACTED]')
                elif re.match(r'\s*listen\s+',value):add('deployment',line,setting='listener',value=value.strip().split(';',1)[0][:240])
        elif kind=='protocol':
            for line,value in enumerate(text.splitlines(),1):
                match=re.match(r'\s*(service|rpc|type|interface)\s+(\w+)',value)
                if match:add('interface',line,interface_type='gRPC' if name.endswith('.proto') else 'GraphQL' if name.endswith(('.graphql','.gql')) else 'RPC',
                    method=match[1],path_or_symbol=match[2],first_receiver='unknown',confidence='declared',declaration_only=True)
    except SoftTimeLimitExceeded:
        raise
    except Exception:
        return [],'configuration_parse_failed'
    return rows,'parsed'
