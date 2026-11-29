from pathlib import Path
import pytest
from streamlit.testing.v1 import AppTest
from src.database import DatabaseError
from src.demo import DemoDatabase

WEB=Path(__file__).resolve().parents[1]


def start(at):
    at.run()
    for box in at.selectbox:box.select(box.options[0])
    at.checkbox[0].check()
    next(b for b in at.button if b.label=='Start annotating').click().run()
    assert not at.exception
    return at


def rendered(at):
    # protobuf includes widget options, markdown, text, and other browser-bound data.
    return "\n".join(str(element.proto) for element in at._tree if hasattr(element, "proto"))


def test_end_to_end_blinding_alternatives_errors_restart(tmp_path, monkeypatch):
    monkeypatch.setenv('DEMO_MODE','true')
    monkeypatch.setenv('DEMO_DATABASE_PATH',str(tmp_path/'demo.sqlite3'))
    at=start(AppTest.from_file(str(WEB/'app.py'),default_timeout=20))
    initial=at.session_state['current_pair']['pair_id']
    recovery=at.session_state['recovery_code']
    for hidden in ('AI_UNCERTAIN','AI_RELEVANT','AI_NOT_RELEVANT','attack_bert_score','candidate_rank','control_label','codex_label','basel/ATTACK-BERT'):
        assert hidden not in rendered(at)
    assert not any('Suggest a better' in b.label for b in at.selectbox)
    at.radio[0].set_value('NOT_RELEVANT').run()
    select=next(b for b in at.selectbox if 'Suggest a better' in b.label)
    assert 'No suitable alternative known' in select.options
    assert len(select.options)==963 # 962 tasks minus current plus two sentinel choices
    select.set_value('NO_ALTERNATIVE')
    at.radio[1].set_value('HIGH')
    at.text_area[0].set_value('Saved draft')
    original=DemoDatabase.submit
    def fail(*args,**kwargs):raise DatabaseError('Temporary database error. Please retry.')
    monkeypatch.setattr(DemoDatabase,'submit',fail)
    next(b for b in at.button if b.label=='Submit and continue').click().run()
    assert at.error
    assert at.session_state['current_pair']['pair_id']==initial
    assert at.text_area[0].value=='Saved draft'
    monkeypatch.setattr(DemoDatabase,'submit',original)
    next(b for b in at.button if b.label=='Submit and continue').click().run()
    assert not at.exception
    assert at.session_state['session_count']==1
    assert at.session_state['current_pair']['pair_id']!=initial
    next(b for b in at.button if b.label=='Finish session').click().run()
    assert any('Thank you' in e.value for e in at.success)
    fresh=AppTest.from_file(str(WEB/'app.py'),default_timeout=20).run()
    fresh.text_input(key='resume_code').set_value(recovery)
    next(b for b in fresh.button if b.label=='Resume session').click().run()
    assert not fresh.exception
    assert fresh.session_state['current_pair']['pair_id']!=initial
    assert fresh.session_state['session_count']==0


def test_consent_and_required_judgment(tmp_path,monkeypatch):
    monkeypatch.setenv('DEMO_MODE','true')
    monkeypatch.setenv('DEMO_DATABASE_PATH',str(tmp_path/'demo.sqlite3'))
    at=AppTest.from_file(str(WEB/'app.py'),default_timeout=20).run()
    next(b for b in at.button if b.label=='Start annotating').click().run()
    assert at.error
    assert 'identifier' not in at.session_state
    at=start(at)
    next(b for b in at.button if b.label=='Submit and continue').click().run()
    assert at.error
    assert at.session_state['session_count']==0


def test_unconfigured_app_fails_closed(monkeypatch):
    monkeypatch.setenv('DEMO_MODE','false')
    monkeypatch.setenv('SUPABASE_URL','')
    at=AppTest.from_file(str(WEB/'app.py')).run()
    assert not at.exception
    assert any('not open yet' in e.value for e in at.info)
    assert not at.radio


def test_admin_no_read_before_password(monkeypatch):
    monkeypatch.setenv('ADMIN_PASSWORD_HASH','')
    import pages.admin as admin
    def fail(*args):raise AssertionError('Unauthenticated database access')
    monkeypatch.setattr(admin,'admin_snapshot',fail)
    at=AppTest.from_string('from pages.admin import render\nrender()',default_timeout=30).run()
    assert not at.exception
    assert not at.dataframe


def test_admin_authenticated_dashboard(monkeypatch):
    from src.security import password_hash
    from src.data_loader import load_dataset
    import pages.admin as admin
    monkeypatch.setenv('ADMIN_PASSWORD_HASH',password_hash('test administrator password'))
    monkeypatch.setenv('SUPABASE_SECRET_KEY','server-only-test-key')
    monkeypatch.setenv('SUPABASE_URL','https://example.supabase.co')
    data=load_dataset()
    p={**data['pairs'][0],'dataset_hash':data['dataset_hash']}
    snapshot={'pairs':[p],'contributors':[],'annotations':[],'datasets':[]}
    calls=[]
    def read(*args):calls.append(args);return snapshot
    monkeypatch.setattr(admin,'admin_snapshot',read)
    at=AppTest.from_string('from pages.admin import render\nrender()',default_timeout=30).run()
    assert not calls
    at.text_input[0].set_value('test administrator password')
    next(b for b in at.button if b.label=='Sign in').click().run()
    assert not at.exception
    assert len(calls)==1
    assert at.metric[0].value=='0'
    assert 'server-only-test-key' not in rendered(at)
    next(b for b in at.button if b.label=='Sign out').click().run()
    assert not at.dataframe
    assert len(calls)==1


def test_required_pair_submission_keeps_supabase_payload(monkeypatch):
    import json
    import httpx
    from src.data_loader import load_dataset, public_pair
    from src.consensus import LABELS

    monkeypatch.setenv('DEMO_MODE', 'false')
    monkeypatch.setenv('AUTH_MODE', 'public')
    monkeypatch.setenv('SUPABASE_URL', 'https://example.supabase.co')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'publishable-test-key')
    monkeypatch.setenv('ANONYMIZATION_SECRET', 's' * 40)
    saved = []

    def rpc(url, **kwargs):
        request = json.loads(kwargs['json']['request_text'])
        assert url == 'https://example.supabase.co/rest/v1/rpc/study_call'
        assert kwargs['headers']['apikey'] == 'publishable-test-key'
        if request['action'] == 'submit':
            saved.append(request['data'])
            result = {'status': 'saved'}
        elif request['action'] == 'register':
            result = {'id': request['identifier']}
        else:
            result = {'registered': True, 'counts': {}, 'seen': [a['pair_id'] for a in saved]}
        return httpx.Response(200, json=result, request=httpx.Request('POST', url))

    monkeypatch.setattr(httpx, 'post', rpc)
    at = start(AppTest.from_file(str(WEB / 'app.py'), default_timeout=30))
    study = load_dataset()
    pair = next(p for p in study['pairs'] if p['attack_id'] == 'T1217' and p['nice_task_id'] == 'T2055')
    at.session_state['current_pair'] = public_pair(pair)
    at.run()
    assert 'Cybercrime Investigation' in rendered(at)
    at.radio[0].set_value(LABELS[0])
    at.radio[1].set_value('HIGH')
    next(b for b in at.button if b.label == 'Submit and continue').click().run()
    assert not at.exception
    assert len(saved) == 1
    assert saved[0]['pair_id'] == pair['pair_id']
    assert saved[0]['human_label'] == LABELS[0]
    assert saved[0]['dataset_hash'] == study['dataset_hash']
    assert not any(k.startswith(('attack_', 'nice_')) for k in saved[0])
    assert at.session_state['session_count'] == 1
    assert at.session_state['current_pair']['pair_id'] != pair['pair_id']
