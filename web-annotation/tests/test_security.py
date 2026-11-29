from pathlib import Path
import re

WEB=Path(__file__).resolve().parents[1]


def test_no_real_secrets_in_deliverable():
    ignored={'.venv','__pycache__','.pytest_cache','exports','release'}
    for p in WEB.rglob('*'):
        if not p.is_file() or any(part in ignored for part in p.parts):continue
        if p.name in ('secrets.toml','.env'):continue # explicitly ignored deployment inputs
        if p.suffix not in ('.py','.md','.toml','.sql','.txt','.example'):continue
        text=p.read_text()
        assert not re.search(r'eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}',text),p
        assert not re.search(r'(?:sb_secret_|hf_)[A-Za-z0-9]{20,}',text),p
    ignore=(WEB.parent/'.gitignore').read_text()
    assert '**/.streamlit/secrets.toml' in ignore
    assert '.env' in ignore


def test_no_service_role_in_participant_modules():
    for name in ('app.py','src/ui.py','src/demo.py','src/security.py'):
        assert 'SUPABASE_SERVICE_ROLE_KEY' not in (WEB/name).read_text()


def test_schema_denies_direct_public_access():
    sql=(WEB/'supabase/schema.sql').read_text()
    for table in ('contributors','annotations','pairs','nice_tasks','datasets'):
        assert f'alter table public.{table} enable row level security' in sql
    assert 'unique(contributor_id,pair_id)' in sql
    assert 'from public, anon, authenticated' in sql
    assert "set search_path = ''" in sql
