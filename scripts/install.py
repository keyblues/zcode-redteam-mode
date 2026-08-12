from __future__ import annotations
import argparse, copy, json, os, platform, re, shutil, subprocess, sys
from datetime import datetime
from pathlib import Path
APP_NAME='zcode-redteam-optin-mode'; APP_VERSION='2.1.0'
AGENTS_BLOCK_START='<!-- zcode-redteam-optin-mode:start -->'; AGENTS_BLOCK_END='<!-- zcode-redteam-optin-mode:end -->'
SESSION_STATUS='Loading session mode context'; PROMPT_STATUS='Dispatching durable red-team workflow'
_MISSING=object()
class ManifestValidationError(ValueError): pass
def configure_stdio()->None:
    for stream in (sys.stdout,sys.stderr):
        reconfigure=getattr(stream,'reconfigure',None)
        if reconfigure: reconfigure(encoding='utf-8',errors='backslashreplace')
def color(text:str,code:str)->str: return text if os.environ.get('NO_COLOR') else f'\033[{code}m{text}\033[0m'
def info(msg:str)->None: print(color(f'[INFO] {msg}','36'))
def warn(msg:str)->None: print(color(f'[WARN] {msg}','33'))
def good(msg:str)->None: print(color(f'[OK] {msg}','32'))
def manifest_path(zcode_home:Path)->Path: return zcode_home/'redteam-install-manifest.json'
def transaction_path(zcode_home:Path)->Path: return zcode_home/'redteam-install-transaction.json'
def normalize_path(value:str|Path)->Path: return Path(value).expanduser().resolve(strict=False)
def detect_zcode_home(explicit:str|None)->Path: return normalize_path(explicit or os.environ.get('ZCODE_HOME') or (Path.home()/'.zcode'))
def detect_agents_home(explicit:str|None)->Path: return normalize_path(explicit or (Path.home()/'.agents'))
def resolve_install_paths(project_home:str|None,zcode_home:str|None,agents_home:str|None)->tuple[Path,Path,Path]:
    if project_home:
        project_root=normalize_path(project_home)
        return project_root/'.zcode', (normalize_path(agents_home) if agents_home else project_root/'.agents'), project_root/'AGENTS.md'
    resolved=detect_zcode_home(zcode_home)
    return resolved, detect_agents_home(agents_home), resolved/'AGENTS.md'
def payload_root(zcode_home:Path)->Path: return zcode_home/'redteam-mode'
def zcode_config_path(zcode_home:Path,project_home:str|None)->Path:
    return zcode_home/'config.json' if project_home else zcode_home/'cli'/'config.json'
def resolve_log_root(zcode_home:Path,explicit:str|None)->Path:
    return normalize_path(explicit) if explicit else normalize_path(zcode_home/'redteam-mode'/'operations')
def runtime_state_locations(zcode_home:Path,operation_root:Path)->list[Path]:
    return [zcode_home/'redteam-mode'/'state',normalize_path(operation_root)]
def _is_within(path:Path,*roots:Path)->bool:
    resolved=path.resolve()
    for root in roots:
        if not root: continue
        root_resolved=root.resolve()
        if resolved == root_resolved: return True
        resolved_str=str(resolved); root_str=str(root_resolved)
        if os.name=='nt':
            resolved_str=resolved_str.casefold(); root_str=root_str.casefold()
        if resolved_str.startswith(root_str+os.sep): return True
    return False

_SAFE_ROOTS:list[Path]=[]

def remove_path(path:Path,dry_run:bool)->None:
    info(f'remove {path}')
    if dry_run or not path.exists(): return
    if _SAFE_ROOTS and not _is_within(path, *_SAFE_ROOTS):
        info(f'SKIP remove {path} — outside safe boundaries ({[str(r) for r in _SAFE_ROOTS]})')
        return
    shutil.rmtree(path) if path.is_dir() else path.unlink()
def copy_file(src:Path,dst:Path,dry_run:bool)->None:
    info(f'copy {src} -> {dst}')
    if dry_run: return
    dst.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(src,dst)
def backup_file(dst:Path,dry_run:bool)->Path:
    backup=dst.with_name(f'{dst.name}.{datetime.now().strftime("%Y%m%d%H%M%S")}.bak')
    info(f'backup {dst} -> {backup}')
    if not dry_run: shutil.copy2(dst,backup)
    return backup
def copy_tree(src:Path,dst:Path,dry_run:bool)->None:
    info(f'copy {src} -> {dst}')
    if dry_run: return
    if dst.exists(): raise ManifestValidationError(f'unmanaged destination already exists: {dst}')
    shutil.copytree(src,dst,ignore=shutil.ignore_patterns('__pycache__','*.pyc','*.pyo'))

def copy_skill_md(src_dir:Path,dst_dir:Path,dry_run:bool)->None:
    """Copy only SKILL.md from a skill directory (ZCode skill card format)."""
    src_file=src_dir/'SKILL.md'
    if not src_file.exists(): return
    info(f'copy skill {src_dir.name}/SKILL.md -> {dst_dir}')
    if dry_run: return
    dst_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_file, dst_dir/'SKILL.md')
def repo_skill_dirs(repo_root:Path)->list[Path]:
    skills_root=repo_root/'agents'/'skills'; return sorted(path for path in skills_root.iterdir() if path.is_dir() and (path/'SKILL.md').is_file()) if skills_root.exists() else []
def managed_agents_block(repo_root:Path)->str:
    body=(repo_root/'zcode'/'AGENTS.md').read_text(encoding='utf-8').strip()
    return f'{AGENTS_BLOCK_START}\n{body}\n{AGENTS_BLOCK_END}\n'
def upsert_agents_file(repo_root:Path,agents_file:Path,dry_run:bool)->None:
    dst=agents_file; block=managed_agents_block(repo_root); info(f"merge {repo_root/'zcode'/'AGENTS.md'} -> {dst}")
    if dry_run: return
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        current=dst.read_text(encoding='utf-8'); pattern=re.compile(rf'{re.escape(AGENTS_BLOCK_START)}.*?{re.escape(AGENTS_BLOCK_END)}\n?', re.S)
        merged=pattern.sub(lambda _: block, current) if pattern.search(current) else f"{current}{'' if current.endswith(chr(10)) or current=='' else chr(10)}\n{block}"
    else: merged=block
    dst.write_text(merged, encoding='utf-8')
def remove_agents_block(agents_file:Path,dry_run:bool)->None:
    dst=agents_file
    if not dst.exists(): return
    info(f'remove managed block from {dst}')
    if dry_run: return
    current=dst.read_text(encoding='utf-8'); pattern=re.compile(rf'\n?{re.escape(AGENTS_BLOCK_START)}.*?{re.escape(AGENTS_BLOCK_END)}\n?', re.S); updated=pattern.sub('\n', current).strip()
    dst.write_text(updated+'\n', encoding='utf-8') if updated else dst.unlink()
def build_redteam_config(repo_root:Path,model:str)->dict:
    doc=json.loads((repo_root/'templates'/'redteam-config.json.example').read_text(encoding='utf-8-sig'))
    redteam=doc.setdefault('redteam',{})
    if model: redteam['model']=model
    return doc
def build_zcode_config_payload(repo_root:Path,zcode_home:Path,log_root:Path,project_home:str|None)->dict:
    src=repo_root/'templates'/'zcode-config.json.template'
    rendered=src.read_text(encoding='utf-8-sig')
    payload_dir=payload_root(zcode_home)
    replacements={
        '{{PYTHON}}':json.dumps(str(Path(sys.executable).resolve(strict=False)))[1:-1],
        '{{PAYLOAD}}':json.dumps(str(payload_dir.resolve(strict=False)))[1:-1],
        '{{LOG_ROOT}}':json.dumps(str(log_root.resolve(strict=False)))[1:-1],
        '{{ZCODE_HOME}}':json.dumps(str(zcode_home.resolve(strict=False)))[1:-1],
    }
    for placeholder,value in replacements.items(): rendered=rendered.replace(placeholder,value)
    return json.loads(rendered)
def _json_deep_merge(base:dict,overlay:dict)->dict:
    merged=copy.deepcopy(base)
    for key,value in overlay.items():
        if isinstance(value,dict) and isinstance(merged.get(key),dict):
            merged[key]=_json_deep_merge(merged[key],value)
        else:
            merged[key]=copy.deepcopy(value)
    return merged
def _merge_hook_events(existing:object,template_events:dict)->dict:
    """Append template hook entries to existing event lists without clobbering.

    Lists are identity-based: an entry already present (normalized JSON
    identity) is skipped so repeated installs stay idempotent, while user-owned
    entries for the same event are preserved.
    """
    merged=copy.deepcopy(existing) if isinstance(existing,dict) else {}
    for event,entries in template_events.items():
        if not isinstance(entries,list): continue
        current=merged.get(event)
        if not isinstance(current,list): current=[]
        existing_ser={json.dumps(entry,ensure_ascii=False,sort_keys=True) for entry in current if isinstance(entry,dict)}
        for entry in entries:
            serialized=json.dumps(entry,ensure_ascii=False,sort_keys=True)
            if serialized not in existing_ser:
                current.append(copy.deepcopy(entry))
        merged[event]=current
    return merged
def is_managed_hook(hook:dict)->bool:
    command=str(hook.get('command',''))
    raw_args=hook.get('args',())
    args=' '.join(str(item) for item in raw_args) if isinstance(raw_args,list) else ''
    status=str(hook.get('statusMessage',''))
    return 'session-start-context.py' in command+args or 'hook-security-context-hook.py' in command+args or status in {SESSION_STATUS, PROMPT_STATUS}
def _scrub_managed_hooks(config:dict)->dict:
    hooks=config.get('hooks') if isinstance(config.get('hooks'),dict) else None
    if hooks is None: return config
    events=hooks.get('events')
    # leave a non-dict (malformed) events value untouched instead of silently
    # deleting the user's data; only scrub properly structured hook entries
    if not isinstance(events,dict): return config
    cleaned_events:dict[str,list]= {}
    for event,entries in events.items():
        if not isinstance(entries,list): continue
        kept=[]
        for entry in entries:
            if not isinstance(entry,dict): continue
            raw_hooks=entry.get('hooks')
            if not isinstance(raw_hooks,list):
                # preserve unknown-shaped entries defensively
                kept.append(copy.deepcopy(entry)); continue
            hooks_kept=[hook for hook in raw_hooks if not is_managed_hook(hook)]
            if hooks_kept:
                cloned=copy.deepcopy(entry); cloned['hooks']=hooks_kept; kept.append(cloned)
        if kept: cleaned_events[event]=kept
    if cleaned_events: hooks['events']=cleaned_events
    else: hooks.pop('events',None)
    return config
def _load_json_file(path:Path)->dict:
    if not path.exists(): return {}
    try: value=json.loads(path.read_text(encoding='utf-8-sig'))
    except (json.JSONDecodeError,OSError) as exc: raise ManifestValidationError(f'invalid JSON at {path}: {exc}') from exc
    if not isinstance(value,dict): raise ManifestValidationError(f'invalid JSON document at {path}: expected an object')
    return value
def _valid_config_merge(metadata:object,dst:Path)->dict:
    if not isinstance(metadata,dict) or not isinstance(metadata.get('path'),str): return {}
    try:
        if normalize_path(metadata['path']) != dst.resolve(strict=False): return {}
    except (OSError,ValueError): return {}
    return metadata
def prepare_zcode_config_merge(repo_root:Path,dst:Path,zcode_home:Path,log_root:Path,project_home:str|None,previous_config_merge:object=None)->tuple[Path,str,str|None,dict]:
    """Merge the managed hooks/MCP payload into the ZCode config file.

    Only standard ZCode keys are touched: `hooks.events` (our two hook entries),
    `hooks.enabled` (forced true, previous value recorded), and
    `mcp.servers.zcode-redteam-runtime`. Ownership is identified by script-path
    markers so user-modified entries survive uninstall.
    """
    template=build_zcode_config_payload(repo_root,zcode_home,log_root,project_home)
    existing_text=dst.read_text(encoding='utf-8-sig') if dst.exists() else ''
    existing=_load_json_file(dst) if dst.exists() else {}
    previous=_valid_config_merge(previous_config_merge,dst)
    existed_before=previous.get('existed_before') if isinstance(previous.get('existed_before'),bool) else dst.exists()
    if not dst.exists():
        merged=_json_deep_merge({},template)
        return dst,existing_text,json.dumps(merged,ensure_ascii=False,indent=2),{'path':str(dst.resolve(strict=False)),'existed_before':False,'previous_enabled':None}
    current=copy.deepcopy(existing)
    # drop any previously managed hook entries first (they carry the old Python
    # or payload path) so an upgrade cleanly replaces them instead of appending
    # duplicates when interpreter or install paths changed
    current=_scrub_managed_hooks(current)
    changed=False
    if previous:
        previous_enabled=previous.get('previous_enabled')
    else:
        original_enabled=current.get('hooks',{}).get('enabled') if isinstance(current.get('hooks'),dict) else _MISSING
        previous_enabled=original_enabled if original_enabled is not _MISSING else None
    hooks=current.get('hooks') if isinstance(current.get('hooks'),dict) else {}
    if 'hooks' not in current: current['hooks']={}; hooks=current['hooks']
    if hooks.get('enabled') is not True:
        hooks['enabled']=True; changed=True
    events=hooks.get('events') if isinstance(hooks.get('events'),dict) else {}
    merged_events=_merge_hook_events(events,template['hooks']['events'])
    if merged_events != events:
        hooks['events']=merged_events; changed=True
    current['hooks']=hooks
    mcp=current.get('mcp') if isinstance(current.get('mcp'),dict) else {}
    if 'mcp' not in current: current['mcp']={}; mcp=current['mcp']
    servers=mcp.get('servers') if isinstance(mcp.get('servers'),dict) else {}
    if 'servers' not in mcp: mcp['servers']={}; servers=mcp['servers']
    if servers.get('zcode-redteam-runtime') != template['mcp']['servers']['zcode-redteam-runtime']:
        servers['zcode-redteam-runtime']=copy.deepcopy(template['mcp']['servers']['zcode-redteam-runtime']); changed=True
    current['mcp']=mcp
    metadata={'path':str(dst.resolve(strict=False)),'existed_before':existed_before,'previous_enabled':previous_enabled}
    return dst,existing_text,(json.dumps(current,ensure_ascii=False,indent=2) if changed else existing_text),metadata
def prepare_zcode_config_removal(dst:Path,manifest_data:dict)->tuple[Path,str,str|None]:
    """Remove managed hooks/MCP entries from the ZCode config file.

    Restores `hooks.enabled` to its pre-install value and removes the file when
    it becomes empty and did not exist before the install.
    """
    if not dst.exists(): return dst,'',None
    existing_text=dst.read_text(encoding='utf-8-sig')
    current=copy.deepcopy(_load_json_file(dst))
    config_merge=manifest_data.get('config_merge') if isinstance(manifest_data,dict) else None
    metadata=_valid_config_merge(config_merge,dst)
    previous_enabled=metadata.get('previous_enabled')
    changed=False
    current=_scrub_managed_hooks(current)
    hooks=current.get('hooks') if isinstance(current.get('hooks'),dict) else {}
    if 'enabled' in hooks and hooks.get('enabled') is True:
        if previous_enabled is not None: hooks['enabled']=previous_enabled
        else: del hooks['enabled']
        changed=True
    if isinstance(current.get('hooks'),dict) and not current['hooks']:
        del current['hooks']; changed=True
    if isinstance(current.get('mcp'),dict) and isinstance(current['mcp'].get('servers'),dict):
        server=current['mcp']['servers'].get('zcode-redteam-runtime')
        args=server.get('args') if isinstance(server,dict) else None
        if isinstance(server,dict) and isinstance(args,list) and any('runtime.mcp_server' in str(item) for item in args):
            del current['mcp']['servers']['zcode-redteam-runtime']; changed=True
        if not current['mcp']['servers']: del current['mcp']['servers']
        if not current['mcp']: del current['mcp']
    rendered=json.dumps(current,ensure_ascii=False,indent=2) if changed else existing_text
    if changed and not metadata.get('existed_before',True) and current=={}:
        rendered=None
    return dst,existing_text,rendered
def apply_config_plan(plan:tuple[Path,str,str|None]|tuple[Path,str,str|None,dict],dry_run:bool)->None:
    dst,existing_text,rendered=plan[0],plan[1],plan[2]
    if rendered==existing_text: return
    if rendered is None:
        info(f'remove config file {dst}')
        if not dry_run and dst.exists(): dst.unlink()
        return
    if dst.exists(): backup_file(dst,dry_run)
    if dry_run: return
    dst.parent.mkdir(parents=True, exist_ok=True); dst.write_text(rendered,encoding='utf-8')
def managed_targets(repo_root:Path,zcode_home:Path,agents_home:Path)->list[Path]:
    payload=payload_root(zcode_home)
    targets=[payload/'hooks',payload/'runtime',payload/'workflows',payload/'prompts',payload/'base-instructions.md',payload/'config.json']
    targets.extend(agents_home/'skills'/skill_dir.name for skill_dir in repo_skill_dirs(repo_root)); return targets
def legacy_cleanup_targets(zcode_home:Path,agents_home:Path)->list[Path]:
    """Narrow legacy targets only (upstream skill residue).

    The ZCode payload lives entirely under `<home>/redteam-mode/`, so flat
    `<home>/{hooks,runtime,workflows,prompts}` directories are never written by
    this installer and must not be swept; removing them could delete unrelated
    user or plugin data.
    """
    return [agents_home/'skills'/'red-team-command-doctrine-old']
def _unique_cleanup_targets(targets:list[Path],protected:set[str]|None=None)->list[Path]:
    protected=protected or set(); unique=[]; seen=set()
    for target in targets:
        key=str(target)
        if key in seen or key in protected: continue
        seen.add(key); unique.append(target)
    return unique
def preflight_cleanup_targets(targets:list[Path],operation:str)->None:
    if not _SAFE_ROOTS: return
    outside=[target for target in targets if target.exists() and not _is_within(target,*_SAFE_ROOTS)]
    if not outside: return
    print(f'ERROR: {operation} blocked because managed paths exist outside the current cleanup scope:',file=sys.stderr)
    for target in outside: print(f'  {target}',file=sys.stderr)
    print('Re-run with the original --agents-home value. No files were changed.',file=sys.stderr)
    raise SystemExit(2)
def _skill_frontmatter_name(skill_md:Path)->str:
    try: text=skill_md.read_text(encoding='utf-8')
    except OSError: return ''
    if not text.startswith('---'): return ''
    parts=text.split('---',2)
    if len(parts)<3: return ''
    for line in parts[1].splitlines():
        line=line.strip()
        if line.startswith('name:'):
            return line.partition(':')[2].strip().strip('"').strip("'")
    return ''
def _adoptable_skill(target:Path,repo_root:Path)->bool:
    """A same-named skill card with valid frontmatter is adoptable (upgrade path)."""
    if target.parent.name!='skills' or not target.is_dir(): return False
    source=repo_root/'agents'/'skills'/target.name
    if not (source/'SKILL.md').is_file(): return False
    return bool(_skill_frontmatter_name(target/'SKILL.md')) and _skill_frontmatter_name(target/'SKILL.md')==_skill_frontmatter_name(source/'SKILL.md')
def preflight_unmanaged_collisions(targets:list[Path],owned_targets:list[Path],repo_root:Path)->None:
    owned={str(path.resolve(strict=False)).casefold() for path in owned_targets}
    collisions=[
        target for target in targets
        if target.exists() and str(target.resolve(strict=False)).casefold() not in owned and not _adoptable_skill(target,repo_root)
    ]
    if not collisions: return
    details='\n'.join(f'  {target}' for target in collisions)
    raise ManifestValidationError(
        'install targets collide with unmanaged files or directories; move them, choose another install root, '
        f'or adopt them through a valid manifest before retrying:\n{details}'
    )
def _validated_absolute_paths(raw_paths:object,source:Path,label:str,field:str='managed_paths')->list[Path]:
    if not isinstance(raw_paths,list): raise ManifestValidationError(f'invalid {label} at {source}: {field} must be a JSON array')
    targets=[]
    for raw in raw_paths:
        if not isinstance(raw,str) or not raw.strip(): raise ManifestValidationError(f'invalid {label} at {source}: {field} entries must be non-empty strings')
        try: target=Path(raw).expanduser()
        except (TypeError,ValueError,OSError) as exc: raise ManifestValidationError(f'invalid {label} at {source}: invalid managed path {raw!r}') from exc
        if not target.is_absolute(): raise ManifestValidationError(f'invalid {label} at {source}: managed path must be absolute: {raw!r}')
        targets.append(target.resolve(strict=False))
    return targets
def validate_manifest_payload(data:object,source:Path)->dict:
    if not isinstance(data,dict): raise ManifestValidationError(f'invalid install manifest at {source}: expected a JSON object')
    raw_targets=data.get('managed_paths')
    _validated_absolute_paths(raw_targets,source,'install manifest')
    return data
def load_manifest_data(zcode_home:Path)->dict:
    manifest=manifest_path(zcode_home)
    if not manifest.exists(): return {}
    try: data=json.loads(manifest.read_text(encoding='utf-8'))
    except (json.JSONDecodeError,OSError) as exc: raise ManifestValidationError(f'invalid install manifest at {manifest}: {exc}') from exc
    return validate_manifest_payload(data,manifest)
def load_manifest_targets(zcode_home:Path)->list[Path]:
    manifest=manifest_path(zcode_home); data=load_manifest_data(zcode_home)
    if not data: return []
    return _validated_absolute_paths(data['managed_paths'],manifest,'install manifest')
def build_manifest_payload(zcode_home:Path,agents_file:Path,agents_home:Path,targets:list[Path],log_root:Path,config_path:Path,config_merge:dict|None=None)->dict:
    skills_root=agents_home/'skills'
    skill_dirs=[str(skills_root/path.name) for path in repo_skill_dirs(Path(__file__).resolve().parents[1])]
    return {'name':APP_NAME,'version':APP_VERSION,'manifest_schema_version':2,'installed_at':datetime.now().isoformat(timespec='seconds'),'managed_paths':[str(path) for path in targets],'merged_files':[str(agents_file),str(config_path)],'skills_paths':{'skills_root':str(skills_root),'skill_dirs':skill_dirs},'log_root':str(log_root),'config_merge':config_merge or {'path':str(config_path),'existed_before':True,'previous_enabled':None}}
def atomic_write_json(path:Path,payload:dict)->None:
    temporary=path.with_name(f'{path.name}.tmp')
    path.parent.mkdir(parents=True,exist_ok=True)
    temporary.write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding='utf-8')
    os.replace(temporary,path)
def validate_transaction_payload(data:object,source:Path)->dict:
    if not isinstance(data,dict): raise ManifestValidationError(f'invalid install transaction at {source}: expected a JSON object')
    if data.get('transaction_schema_version')!=1: raise ManifestValidationError(f'invalid install transaction at {source}: unsupported transaction_schema_version')
    if data.get('state') not in {'prepared','deployed','validation_failed','deployment_failed'}: raise ManifestValidationError(f'invalid install transaction at {source}: invalid state')
    previous=data.get('previous_manifest')
    if previous is not None: validate_manifest_payload(previous,source)
    validate_manifest_payload(data.get('candidate_manifest'),source)
    _validated_absolute_paths(data.get('previous_targets'),source,'install transaction','previous_targets')
    _validated_absolute_paths(data.get('candidate_targets'),source,'install transaction','candidate_targets')
    return data
def load_transaction_data(zcode_home:Path)->dict:
    transaction=transaction_path(zcode_home)
    if not transaction.exists(): return {}
    try: data=json.loads(transaction.read_text(encoding='utf-8'))
    except (json.JSONDecodeError,OSError) as exc: raise ManifestValidationError(f'invalid install transaction at {transaction}: {exc}') from exc
    return validate_transaction_payload(data,transaction)
def transaction_targets(zcode_home:Path)->list[Path]:
    transaction=transaction_path(zcode_home); data=load_transaction_data(zcode_home)
    if not data: return []
    targets=[]
    targets.extend(_validated_absolute_paths(data['previous_targets'],transaction,'install transaction','previous_targets'))
    targets.extend(_validated_absolute_paths(data['candidate_targets'],transaction,'install transaction','candidate_targets'))
    return _unique_cleanup_targets(targets)
def begin_transaction(zcode_home:Path,agents_home:Path,previous_manifest:dict,candidate_manifest:dict,previous_targets:list[Path],candidate_targets:list[Path],dry_run:bool)->None:
    if dry_run: return
    now=datetime.now().isoformat(timespec='seconds')
    payload={
        'name':APP_NAME,
        'transaction_schema_version':1,
        'state':'prepared',
        'started_at':now,
        'updated_at':now,
        'zcode_home':str(zcode_home),
        'agents_home':str(agents_home),
        'previous_manifest':previous_manifest or None,
        'candidate_manifest':candidate_manifest,
        'previous_targets':[str(path) for path in previous_targets],
        'candidate_targets':[str(path) for path in candidate_targets],
    }
    info(f'write pending install transaction {transaction_path(zcode_home)}'); atomic_write_json(transaction_path(zcode_home),payload)
def update_transaction(zcode_home:Path,state:str,error:BaseException|None=None,dry_run:bool=False)->None:
    if dry_run: return
    transaction=transaction_path(zcode_home); data=load_transaction_data(zcode_home)
    if not data: return
    data['state']=state; data['updated_at']=datetime.now().isoformat(timespec='seconds')
    if error is not None: data['error']=f'{error.__class__.__name__}: {error}'
    elif 'error' in data: del data['error']
    atomic_write_json(transaction,data)
def remove_transaction(zcode_home:Path,dry_run:bool)->None: remove_path(transaction_path(zcode_home),dry_run)
def prepare_manifest_payload(zcode_home:Path,payload:dict,dry_run:bool)->tuple[Path,Path]|None:
    manifest=manifest_path(zcode_home); candidate=manifest.with_name(f'{manifest.name}.tmp'); info(f'prepare manifest {candidate}')
    if dry_run: return None
    manifest.parent.mkdir(parents=True,exist_ok=True); candidate.write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding='utf-8')
    return manifest,candidate
def commit_manifest(plan:tuple[Path,Path]|None,dry_run:bool)->None:
    if dry_run or plan is None: return
    manifest,candidate=plan; info(f'commit manifest {manifest}'); os.replace(candidate,manifest)
def discard_manifest(plan:tuple[Path,Path]|None)->None:
    if plan is None: return
    candidate=plan[1]
    if candidate.exists(): candidate.unlink()
def prepare_upgrade_cleanup(zcode_home:Path,agents_home:Path,agents_file:Path,config_path:Path,default_targets:list[Path],pending_targets:list[Path]|None=None)->list[Path]:
    previous_targets=load_manifest_targets(zcode_home); recorded_targets=_unique_cleanup_targets(previous_targets + list(pending_targets or [])); protected={str(agents_file), str(zcode_home/'AGENTS.md'), str(config_path)}
    # legacy targets are swept only on a real upgrade (recorded manifest targets
    # exist); a fresh install must never remove unowned directories
    cleanup_targets=_unique_cleanup_targets(recorded_targets + legacy_cleanup_targets(zcode_home,agents_home),protected) if recorded_targets else []
    preflight_cleanup_targets(cleanup_targets,'upgrade cleanup')
    return cleanup_targets
def apply_upgrade_cleanup(cleanup_targets:list[Path],dry_run:bool)->None:
    for target in cleanup_targets: remove_path(target,dry_run)
def run_validate(repo_root:Path,zcode_home:Path,dry_run:bool,manifest_candidate:Path|None=None)->None:
    if dry_run: return
    command=[sys.executable,str(repo_root/'scripts'/'validate.py'),'--zcode-home',str(zcode_home)]
    if manifest_candidate is not None: command.extend(['--manifest',str(manifest_candidate)])
    subprocess.run(command,check=True)
def uninstall(repo_root:Path,zcode_home:Path,agents_home:Path,agents_file:Path,project_home:str|None,dry_run:bool)->None:
    manifest_data=load_manifest_data(zcode_home); pending_data=load_transaction_data(zcode_home); ownership_data=pending_data.get('candidate_manifest') if pending_data else manifest_data
    recorded_targets=_unique_cleanup_targets(load_manifest_targets(zcode_home) + transaction_targets(zcode_home))
    if not recorded_targets and not ownership_data:
        print(
            f'ERROR: no red-team install manifest found under {zcode_home}; '
            'nothing was uninstalled. Re-run with the same --zcode-home/--project-home '
            'and --agents-home values used during installation.',
            file=sys.stderr,
        )
        raise SystemExit(2)
    config_dst=zcode_config_path(zcode_home,project_home)
    # resolve the config file recorded in the manifest so uninstall works even
    # when the user omits the original scope flag
    recorded_merge=ownership_data.get('config_merge') if isinstance(ownership_data,dict) else None
    if isinstance(recorded_merge,dict) and isinstance(recorded_merge.get('path'),str) and recorded_merge['path'].strip():
        config_dst=normalize_path(recorded_merge['path'])
    # likewise recover the AGENTS.md path recorded in merged_files so a
    # project-scope install is fully cleaned even when --project-home is omitted
    recorded_merged_files=ownership_data.get('merged_files') if isinstance(ownership_data,dict) else None
    if isinstance(recorded_merged_files,list):
        for raw in recorded_merged_files:
            try: candidate=Path(str(raw))
            except (TypeError,ValueError): continue
            if candidate.name=='AGENTS.md':
                agents_file=normalize_path(candidate); break
    config_plan=prepare_zcode_config_removal(config_dst,ownership_data or manifest_data)
    targets=_unique_cleanup_targets(recorded_targets + (legacy_cleanup_targets(zcode_home,agents_home) if recorded_targets else []))
    preflight_cleanup_targets(targets,'uninstall')
    info(f'apply managed config removal -> {config_plan[0]}'); apply_config_plan(config_plan,dry_run)
    for target in targets: remove_path(target,dry_run)
    remove_agents_block(agents_file,dry_run)
    remove_path(manifest_path(zcode_home),dry_run); remove_transaction(zcode_home,dry_run)
def main()->None:
    parser=argparse.ArgumentParser(description='Install zcode-redteam-optin-mode into a ZCode home or project.')
    parser.add_argument('--zcode-home', help='ZCode home directory (default: $ZCODE_HOME or ~/.zcode). Hooks and the MCP runtime are deployed under <home>/redteam-mode and registered in <home>/cli/config.json.')
    parser.add_argument('--agents-home', help='Skill installation destination (default: ~/.agents; ZCode scans ~/.agents/skills).')
    parser.add_argument('--project-home', help='Project root. Installs under PATH/.zcode (workspace scope) and merges PATH/AGENTS.md.')
    parser.add_argument('--log-root', help='Durable operation root for SQLite state, events, and evidence artifacts.')
    parser.add_argument('--model', help='Optional: active model used to select the runtime Jailbreak profile. Falls back to ZCODE_MODEL or runtime detection.')
    parser.add_argument('--dry-run', action='store_true', help='Preview installation, upgrade, or uninstall actions without writing files.')
    parser.add_argument('--uninstall', action='store_true', help='Remove managed files, hooks, MCP entries, and AGENTS.md blocks.')
    args=parser.parse_args()
    repo_root=Path(__file__).resolve().parents[1]; zcode_home,agents_home,agents_file=resolve_install_paths(args.project_home,args.zcode_home,args.agents_home)
    log_root=resolve_log_root(zcode_home,args.log_root)
    if args.uninstall and not args.log_root:
        installed_manifest=load_manifest_data(zcode_home)
        recorded_log_root=installed_manifest.get('log_root') if installed_manifest else None
        if isinstance(recorded_log_root,str) and recorded_log_root.strip(): log_root=normalize_path(recorded_log_root)
    _SAFE_ROOTS.extend([zcode_home, agents_home, repo_root])
    if args.project_home: _SAFE_ROOTS.append(agents_file.parent)
    info(f'platform: {platform.system()}'); info(f'zcode home: {zcode_home}'); info(f'agents home: {agents_home}')
    info(f'AGENTS.md: {agents_file}')
    info(f'log root: {log_root}')
    current_targets=managed_targets(repo_root,zcode_home,agents_home)
    if args.uninstall:
        uninstall(repo_root,zcode_home,agents_home,agents_file,args.project_home,args.dry_run)
        info('runtime session state and memory are preserved after uninstall; possible locations:')
        for location in runtime_state_locations(zcode_home,log_root): info(f'  {location}')
        good('uninstall complete'); return
    config_dst=zcode_config_path(zcode_home,args.project_home)
    info(f"preflight config merge {repo_root/'templates'/'zcode-config.json.template'} -> {config_dst}")
    previous_manifest=load_manifest_data(zcode_home); pending_data=load_transaction_data(zcode_home); ownership_data=pending_data.get('candidate_manifest') if pending_data else previous_manifest
    config_plan=prepare_zcode_config_merge(repo_root,config_dst,zcode_home,log_root,args.project_home,ownership_data.get('config_merge') if ownership_data else None)
    pending_targets=transaction_targets(zcode_home); previous_targets=_unique_cleanup_targets(load_manifest_targets(zcode_home)+pending_targets)
    preflight_unmanaged_collisions(current_targets,previous_targets,repo_root)
    cleanup_targets=prepare_upgrade_cleanup(zcode_home,agents_home,agents_file,config_dst,current_targets,pending_targets)
    candidate_manifest=build_manifest_payload(zcode_home,agents_file,agents_home,current_targets,log_root,config_dst,config_plan[3])
    begin_transaction(zcode_home,agents_home,previous_manifest,candidate_manifest,previous_targets,current_targets,args.dry_run)
    manifest_plan=None; deployed=False
    try:
        apply_upgrade_cleanup(cleanup_targets,args.dry_run)
        payload=payload_root(zcode_home)
        redteam_config=build_redteam_config(repo_root,args.model)
        info(f'write red-team config -> {payload/"config.json"}')
        if not args.dry_run:
            payload.mkdir(parents=True,exist_ok=True)
            (payload/'config.json').write_text(json.dumps(redteam_config,ensure_ascii=False,indent=2),encoding='utf-8')
        copy_file(repo_root/'instruction.ctf.md',payload/'base-instructions.md',args.dry_run)
        copy_tree(repo_root/'zcode'/'hooks',payload/'hooks',args.dry_run)
        copy_tree(repo_root/'zcode'/'runtime',payload/'runtime',args.dry_run)
        copy_tree(repo_root/'zcode'/'workflows',payload/'workflows',args.dry_run)
        copy_tree(repo_root/'zcode'/'prompts',payload/'prompts',args.dry_run)
        upsert_agents_file(repo_root,agents_file,args.dry_run)
        for skill_dir in repo_skill_dirs(repo_root): copy_skill_md(skill_dir, agents_home/'skills'/skill_dir.name, args.dry_run)
        info(f'apply config merge -> {config_plan[0]}'); apply_config_plan(config_plan,args.dry_run)
        deployed=True; update_transaction(zcode_home,'deployed',dry_run=args.dry_run)
        manifest_plan=prepare_manifest_payload(zcode_home,candidate_manifest,args.dry_run)
        run_validate(repo_root,zcode_home,args.dry_run,manifest_plan[1] if manifest_plan else None)
        commit_manifest(manifest_plan,args.dry_run); remove_transaction(zcode_home,args.dry_run); good('install complete')
    except BaseException as exc:
        discard_manifest(manifest_plan)
        try: update_transaction(zcode_home,'validation_failed' if deployed else 'deployment_failed',error=exc,dry_run=args.dry_run)
        except Exception as transaction_exc: warn(f'could not update pending transaction: {transaction_exc}')
        raise
if __name__=='__main__':
    configure_stdio()
    try: main()
    except ManifestValidationError as exc:
        print(f'ERROR: {exc}',file=sys.stderr); raise SystemExit(2)
