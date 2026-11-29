import httpx
import pytest
from src.database import Supabase, DatabaseError
from src.demo import DemoDatabase


def answer():
    return {'pair_id':'pair-a','human_label':'NOT_RELEVANT','confidence':'HIGH','comment':'draft',
            'dataset_hash':'d','alternative_task_id':None}


def test_duplicate_and_restart_persistence(tmp_path):
    path=tmp_path/'test.sqlite3'
    db=DemoDatabase(path)
    db.register('person','community',{'consent':True})
    assert db.submit('person','community',answer())['status']=='saved'
    restarted=DemoDatabase(path)
    assert restarted.submit('person','community',answer())['status']=='already_saved'
    assert restarted.state('person','community','d')['seen']==['pair-a']
    assert restarted.state('person','community','d')['counts']=={'pair-a':{'NOT_RELEVANT':1}}


def test_supabase_error_redacted_and_request_uses_anon(monkeypatch):
    captured={}
    def fail(url, **kwargs):
        captured.update(kwargs)
        raise httpx.ConnectError('DO_NOT_EXPOSE_PRIVATE_HEADERS')
    monkeypatch.setattr(httpx,'post',fail)
    db=Supabase('https://example.supabase.co','anon-test-key','s'*40)
    with pytest.raises(DatabaseError) as error:db.submit('a'*64,'community',answer())
    assert 'DO_NOT_EXPOSE' not in str(error.value)
    assert captured['headers']['apikey']=='anon-test-key'
    assert 'signature' in captured['json']


@pytest.mark.parametrize('key,bearer', [
    ('sb_publishable_test', False),
    ('sb_secret_test', False),
    ('legacy-jwt', True),
])
def test_rest_key_headers(monkeypatch, key, bearer):
    from src.database import admin_snapshot
    calls = []
    def post(url, **kwargs):
        calls.append(kwargs['headers'])
        return httpx.Response(200, json={'status': 'ok'}, request=httpx.Request('POST', url))
    monkeypatch.setattr(httpx, 'post', post)
    if not key.startswith('sb_secret_'):
        assert Supabase('https://example.supabase.co', key, 's'*40).state('a'*64, 'community', 'd') == {'status': 'ok'}
    admin_snapshot('https://example.supabase.co', key)
    for headers in calls:
        assert headers['apikey'] == key
        assert ('Authorization' in headers) is bearer
        if bearer:
            assert headers['Authorization'] == 'Bearer ' + key


def test_http_status_is_visible_but_response_secrets_are_not(monkeypatch):
    def post(url, **kwargs):
        return httpx.Response(401, text='PRIVATE_SERVER_DETAILS', request=httpx.Request('POST', url))
    monkeypatch.setattr(httpx, 'post', post)
    with pytest.raises(DatabaseError) as error:
        Supabase('https://example.supabase.co', 'sb_publishable_test', 's'*40).state('a'*64, 'community', 'd')
    assert 'HTTP 401' in str(error.value)
    assert 'PRIVATE_SERVER_DETAILS' not in str(error.value)
    assert 'sb_publishable_test' not in str(error.value)


def test_missing_dataset_has_actionable_redacted_error(monkeypatch):
    def post(url, **kwargs):
        return httpx.Response(400, json={
            'code': 'P0001', 'message': 'Dataset not provisioned',
            'details': 'PRIVATE_SERVER_DETAILS',
        }, request=httpx.Request('POST', url))
    monkeypatch.setattr(httpx, 'post', post)
    with pytest.raises(DatabaseError) as error:
        Supabase('https://example.supabase.co', 'sb_publishable_test', 's'*40).state('a'*64, 'community', 'd')
    assert 'operator must import the study dataset' in str(error.value)
    assert 'PRIVATE_SERVER_DETAILS' not in str(error.value)
