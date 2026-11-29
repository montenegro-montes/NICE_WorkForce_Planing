import importlib.util
from pathlib import Path

import httpx


spec = importlib.util.spec_from_file_location('study_manage', Path(__file__).resolve().parents[1] / 'scripts/manage.py')
manage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(manage)


def test_configure_rpc_accepts_no_content(monkeypatch):
    def post(url, **kwargs):
        return httpx.Response(204, request=httpx.Request('POST', url))
    monkeypatch.setattr(httpx, 'post', post)
    assert manage.rpc({'SUPABASE_URL': 'https://example.supabase.co',
                       'SUPABASE_SECRET_KEY': 'sb_secret_test'},
                      'configure_study', {'secret': 's' * 40}) is None
