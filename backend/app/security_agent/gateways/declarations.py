"""Restricted syntax projections. Never returns source snippets, bodies or call edges.

The existing Tree-sitter parser owns syntax parsing. Consumers only select
allowlisted declaration fields; unsupported/dynamic bindings remain unknown.
"""
import ast
import re
from uuid import UUID, uuid5

from app.analysis.parsing import AstParser


METHODS = {'get', 'post', 'put', 'delete', 'patch', 'options', 'head', 'route', 'websocket', 'handlefunc', 'handle'}
JAVA_ROUTES = {'RequestMapping', 'GetMapping', 'PostMapping', 'PutMapping', 'DeleteMapping', 'PatchMapping',
               'Path', 'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'MessageMapping', 'GraphQLMapping', 'QueryMapping', 'MutationMapping','KafkaListener','RabbitListener','JmsListener','GrpcService','ServerEndpoint'}
AUTH = {'PreAuthorize', 'Secured', 'RolesAllowed', 'PermitAll', 'DenyAll', 'Authenticated'}


def literal(node):
    """Only string literals; no evaluation or arbitrary expression serialization."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value[:240]
    if hasattr(node, 'type') and node.type in {'string_literal', 'interpreted_string_literal', 'raw_string_literal', 'string'}:
        text = node.text.decode('utf-8', 'replace')
        if len(text) < 500 and text[:1] in {'"', "'", '`'}:
            return text[1:-1][:240]
    return None


def project_python(raw):
    root = ast.parse(raw)
    rows = []
    prefixes = {}
    def declaration(kind, line, **data):
        rows.append({'kind': kind, 'line': line, 'data': data})
    def target_name(node):
        if isinstance(node, ast.Name):return node.id
        if isinstance(node, ast.Attribute):return node.attr
        return 'dynamic'
    def walk(nodes, owner=''):
        for node in nodes:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [node.module or ''] if isinstance(node, ast.ImportFrom) else [item.name for item in node.names]
                for name in names:declaration('import', node.lineno, module=name)
            elif isinstance(node, ast.ClassDef):
                walk(node.body, owner+node.name+'.')
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for item in node.decorator_list:
                    if not isinstance(item, ast.Call):continue
                    name = target_name(item.func)
                    if name.lower() not in METHODS and name not in {'command', 'group', 'task', 'subscriber', 'route'}:continue
                    path = literal(item.args[0]) if item.args else None
                    receiver = item.func.value.id if isinstance(item.func, ast.Attribute) and isinstance(item.func.value, ast.Name) else ''
                    methods = [name.upper()]
                    for key in item.keywords:
                        if key.arg == 'methods' and isinstance(key.value, (ast.List, ast.Tuple)):
                            methods = [literal(value) for value in key.value.elts if literal(value)]
                    declaration('interface', item.lineno, interface_type='CLI' if name in {'command','group'} else 'WebSocket' if name=='websocket' else 'Message Consumer' if name in {'subscriber','task'} else 'REST',
                        method=','.join(methods), path_or_symbol=(prefixes.get(receiver,'')+(path or '<dynamic>')),
                        first_receiver=owner+node.name, declaration_only=True,
                        declared_auth_metadata=[target_name(d.func if isinstance(d,ast.Call) else d) for d in node.decorator_list
                            if target_name(d.func if isinstance(d,ast.Call) else d) in {'login_required','permission_required','requires_auth'}],
                        confidence='declared' if path is not None else 'unknown')
                if not owner and not node.name.startswith('_') and node.name!='main':
                    declaration('interface',node.lineno,interface_type='Public / Exported API',method='declare',path_or_symbol=node.name,first_receiver=node.name,declaration_only=True,confidence='candidate',exposure_basis='Python模块可见名称；外部可达性未知')
                if node.name == 'main':declaration('interface',node.lineno,interface_type='CLI',method='invoke',path_or_symbol=owner+node.name,first_receiver=owner+node.name,declaration_only=True,confidence='candidate')
                # Crucial: no recursive visit to node.body, defaults or expressions.
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if isinstance(value, ast.Call) and target_name(value.func) in {'APIRouter','Blueprint','FastAPI','Flask'}:
                    targets = node.targets if isinstance(node,ast.Assign) else [node.target]
                    for target in targets:
                        if isinstance(target,ast.Name):
                            prefixes[target.id] = next((literal(k.value) for k in value.keywords if k.arg in {'prefix','url_prefix'}), '') or ''
                            declaration('import',node.lineno,module=target_name(value.func),declaration='application_constructor')
                if isinstance(value,(ast.List,ast.Tuple)):
                    for entry in value.elts:
                        if isinstance(entry,ast.Call) and target_name(entry.func) in {'path','re_path'} and len(entry.args)>=2:
                            declaration('interface',entry.lineno,interface_type='REST',method='ANY',path_or_symbol=literal(entry.args[0]) or '<dynamic>',
                                first_receiver=target_name(entry.args[1]),declaration_only=True,confidence='declared')
    walk(root.body)
    return rows


def project_tree(language, raw):
    rows=[]
    def add(kind,node,**data):rows.append({'kind':kind,'line':node.start_point.row+1,'data':data})
    def field(node,name):return node.child_by_field_name(name)
    def identifier(node):
        if node is None:return 'unknown'
        if node.type in {'identifier','field_identifier','type_identifier','namespace_identifier','package_identifier'}:
            return node.text.decode('utf-8','replace')[:160]
        for child in node.named_children:
            value=identifier(child)
            if value!='unknown':return value
        return 'unknown'
    def descendants(node,types):
        stack=[node];count=0
        while stack and count<100000:
            current=stack.pop();count+=1
            if current.type in types:yield current
            stack.extend(reversed(current.named_children))
    def java_annotations(node):
        result=[]
        modifiers=next((c for c in node.named_children if c.type=='modifiers'),None)
        if modifiers:
            for item in modifiers.named_children:
                if item.type in {'annotation','marker_annotation'}:
                    name=identifier(field(item,'name'))
                    values=[literal(s) for s in descendants(item,{'string_literal'}) if literal(s) is not None] if name in JAVA_ROUTES|AUTH else []
                    result.append((name,values,item))
        return result
    def consume(tree):
        def walk(node,prefix='',owner=''):
            if node.type in {'import_declaration','import_spec','package_declaration','package_clause','preproc_include'}:
                # Imports/includes contain no executable function body.
                text=node.text.decode('utf-8','replace')[:500]
                add('import',node,module=re.sub(r'\s+',' ',text))
                return
            if language=='Java' and node.type in {'class_declaration','interface_declaration','record_declaration','enum_declaration'}:
                for annotation,values,origin in java_annotations(node):
                    if annotation in {'ServerEndpoint','GrpcService'}:
                        add('interface',origin,interface_type='WebSocket' if annotation=='ServerEndpoint' else 'gRPC',method='declare',path_or_symbol=values[0] if values else identifier(field(node,'name')),first_receiver='unknown',declaration_only=True,confidence='declared')
                routes=[values[0] for name,values,_ in java_annotations(node) if name in JAVA_ROUTES and values]
                for child in node.named_children:
                    if child.type in {'class_body','interface_body','enum_body'}:walk(child,prefix+(routes[0] if routes else ''),identifier(field(node,'name'))+'.')
                return
            if language=='Java' and node.type in {'method_declaration','constructor_declaration'}:
                name=identifier(field(node,'name'));annotations=java_annotations(node)
                for annotation,values,origin in annotations:
                    if annotation not in JAVA_ROUTES:continue
                    category='GraphQL' if 'Mapping' in annotation and annotation.startswith(('GraphQL','Query','Mutation')) else 'Message Consumer' if annotation in {'KafkaListener','RabbitListener','JmsListener'} else 'RPC' if annotation in {'MessageMapping','GrpcService'} else 'WebSocket' if annotation=='ServerEndpoint' else 'REST'
                    add('interface',origin,interface_type=category,method=annotation.removesuffix('Mapping').upper(),
                        path_or_symbol=prefix+(values[0] if values else '<dynamic>'),first_receiver=owner+name,
                        declared_auth_metadata=[{'annotation':key,'declared_values':vals} for key,vals,_ in annotations if key in AUTH],
                        declaration_only=True,confidence='declared' if values else 'unknown')
                modifiers=next((c for c in node.children if c.type=='modifiers'),None)
                if modifiers and any(c.type=='public' for c in modifiers.children):
                    add('interface',node,interface_type='Public / Exported API',method='declare',path_or_symbol=owner+name,
                        first_receiver=owner+name,declaration_only=True,confidence='declared')
                return  # Do not traverse the method body.
            if language in {'C','C++','Go'} and node.type in {'function_definition','function_declaration','method_declaration','declaration'}:
                if language=='Go':
                    name=identifier(field(node,'name'))
                    exported=name[:1].isupper()
                else:
                    declarator=field(node,'declarator')
                    name=identifier(declarator)
                    exported=not any(c.type=='storage_class_specifier' and c.text==b'static' for c in node.named_children)
                if name!='unknown' and (exported or name=='main'):
                    add('interface',node,interface_type='CLI' if name=='main' else 'Public / Exported API',method='declare',
                        path_or_symbol=name,first_receiver=name,declaration_only=True,confidence='declared')
                if language=='Go':
                    # Only routing/listener declaration operands; never call graph or callback body.
                    body=field(node,'body')
                    if body:
                        for call in descendants(body,{'call_expression'}):
                            function=field(call,'function');args=field(call,'arguments')
                            if not function or function.type!='selector_expression' or not args:continue
                            method=identifier(field(function,'field'));arguments=args.named_children
                            if method.lower() in METHODS and arguments and literal(arguments[0]) is not None:
                                callback=identifier(arguments[1]) if len(arguments)>1 and arguments[1].type=='identifier' else 'unknown'
                                add('interface',call,interface_type='REST',method=method.upper(),path_or_symbol=literal(arguments[0]),
                                    first_receiver=callback,declaration_only=True,confidence='candidate',binding_limit='接收器/运行可达性未核实')
                            elif method in {'Listen','ListenPacket'} and len(arguments)>=2 and literal(arguments[0]) in {'unix','unixgram','unixpacket','tcp','tcp4','tcp6','udp'} and literal(arguments[1]) is not None:
                                add('interface',call,interface_type='IPC' if literal(arguments[0]).startswith('unix') else 'Network Listener',method=literal(arguments[0]),path_or_symbol=literal(arguments[1]),first_receiver='unknown',declaration_only=True,confidence='candidate',binding_limit='仅监听声明，处理器与运行可达性未知')
                            elif method in {'ListenAndServe','ListenAndServeTLS'} and arguments and literal(arguments[0]) is not None:
                                add('deployment',call,setting='listener',value=literal(arguments[0]),declaration_only=True)
                return
            # Do not visit arbitrary literals/expressions or serialize entire nodes.
            for child in node.named_children:walk(child,prefix,owner)
        walk(tree.root_node)
    summary=AstParser().parse(language,raw,consumer=consume)
    return rows,summary


def declarations(snapshot_id,path,language,raw):
    try:
        if language=='Python':rows=project_python(raw);status='parsed'
        else:
            rows,summary=project_tree(language,raw);status='syntax_limit' if summary.get('reason') else summary['parse_status']
    except (SyntaxError,UnicodeError,ValueError,RecursionError):
        rows=[];status='syntax_error'
    for row in rows:
        if row['kind']=='interface':
            row['data']['interface_id']=str(uuid5(UUID(str(snapshot_id)),path+':'+str(row['line'])+':'+str(row['data'])))
    return rows,status
