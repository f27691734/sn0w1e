#!/usr/bin/env python3
"""Reject executable retired engines and stale runtime entry points."""
import ast
from importlib.util import resolve_name
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
PREFIXES=('app.agent','app.agent_v2','app.verification','app.audit_dispatch')

def check(root=ROOT):
    errors=[]
    for name in ('agent','agent_v2','verification','audit_dispatch.py'):
        if (root/'backend/app'/name).exists():errors.append('Retired runtime remains: '+name)
    for path in (root/'backend/app').rglob('*.py'):
        module='app.'+'.'.join(path.relative_to(root/'backend/app').with_suffix('').parts)
        package=module.removesuffix('.__init__') if path.name=='__init__.py' else module.rsplit('.',1)[0]
        for node in ast.walk(ast.parse(path.read_text())):
            names=[]
            if isinstance(node,ast.Import):names=[x.name for x in node.names]
            if isinstance(node,ast.ImportFrom):
                base=resolve_name('.'*node.level+(node.module or ''),package) if node.level else node.module or ''
                names=[base,*[base+'.'+x.name for x in node.names]]
            for name in names:
                if any(name==p or name.startswith(p+'.') for p in PREFIXES):errors.append(f'{path}:{node.lineno}: retired dependency {name}')
    for path in (root/'frontend/src').rglob('*'):
        if path.suffix in {'.ts','.vue'} and any(x in path.read_text() for x in ('/agent-v2/','/agent-runs','/agent/config','VerificationPanel','AgentAudits')):
            errors.append('Retired frontend dependency: '+str(path))
    return errors

if __name__=='__main__':
    errors=check();print('\n'.join(errors) if errors else 'PASS: no retired Agent/verification runtimes or frontend entry points.')
    raise SystemExit(bool(errors))
