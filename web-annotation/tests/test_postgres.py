"""Optional live SQL integration tests against a disposable LOCAL PostgreSQL database.

Set TEST_DATABASE_URL to a local database whose name starts ciso_annotation_test.
The fixture clears only study tables in that explicitly disposable database.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
from pathlib import Path
import time

import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict
from psycopg.types.json import Jsonb

from src.data_loader import load_dataset
from src.security import signed_request

DSN=os.environ.get('TEST_DATABASE_URL')
pytestmark=pytest.mark.skipif(not DSN,reason='Set TEST_DATABASE_URL to run local PostgreSQL integration tests')
SECRET='integration-test-secret-with-at-least-32-characters'
PROFILE={'consent':True,'professional_profile':'Academic/researcher','experience_range':'1–3 years',
         'attack_familiarity':'High','nice_familiarity':'Medium'}


@pytest.fixture(scope='module')
def database():
    cfg=conninfo_to_dict(DSN)
    assert cfg.get('host') in ('127.0.0.1','localhost')
    assert cfg.get('dbname','').startswith('ciso_annotation_test')
    with psycopg.connect(DSN,autocommit=True) as db:
        for role in ('anon','authenticated','service_role'):
            if not db.execute('select 1 from pg_roles where rolname=%s',(role,)).fetchone():
                db.execute(f'create role {role} nologin')
        db.execute('alter role service_role bypassrls')
        # Mirror broad legacy Supabase defaults; migration must explicitly revoke them.
        db.execute('alter default privileges in schema public grant all on tables to anon,authenticated,service_role')
        db.execute('alter default privileges in schema public grant all on functions to anon,authenticated,service_role')
        schema=(Path(__file__).resolve().parents[1]/'supabase/schema.sql').read_text()
        db.execute(schema)
        db.execute(schema) # migration must be repeatable
    return DSN


@pytest.fixture
def study(database):
    data=load_dataset()
    data['pairs']=data['pairs'][:3]
    with psycopg.connect(database,autocommit=True) as db:
        db.execute('truncate public.annotations,public.contributors,public.pairs,public.nice_tasks,public.datasets cascade')
        db.execute('select public.configure_study(%s)',(SECRET,))
        db.execute('select public.bootstrap_study(%s)',(Jsonb(data),))
        db.execute('select public.bootstrap_study(%s)',(Jsonb(data),))
    return data


def rpc(action, person=1, group='community', **data):
    ident=hashlib.sha256(str(person).encode()).hexdigest()
    signed=signed_request(SECRET,action,ident,group,data)
    with psycopg.connect(DSN) as db:
        db.execute('set local role anon')
        return db.execute('select public.study_call(%s,%s)',(signed['request_text'],signed['signature'])).fetchone()[0]


def submit(study, label='DIRECTLY_RELEVANT', person=1, **extra):
    data={'pair_id':study['pairs'][0]['pair_id'],'dataset_hash':study['dataset_hash'],'human_label':label,
          'confidence':'HIGH','alternative_task_id':None,'comment':'','app_version':'test',
          'sampling_strategy':'test','sampling_seed':'test',**extra}
    return rpc('submit',person,**data)


def test_live_duplicate_and_server_timestamp(study):
    rpc('register',**PROFILE)
    assert submit(study)['status']=='saved'
    assert submit(study,label='NOT_RELEVANT')['status']=='already_saved'
    state=rpc('state',dataset_hash=study['dataset_hash'])
    assert state['seen']==[study['pairs'][0]['pair_id']]
    assert state['counts'][state['seen'][0]]=={'DIRECTLY_RELEVANT':1}
    with psycopg.connect(DSN) as db:
        row=db.execute('select human_label,created_at,contributor_group from annotations').fetchone()
        assert row[0]=='DIRECTLY_RELEVANT' and row[1] and row[2]=='community'


def test_live_constraints_and_consent(study):
    with pytest.raises(psycopg.Error):rpc('register',**{**PROFILE,'consent':False})
    rpc('register',**PROFILE)
    for changes in ({'human_label':'BAD'}, {'confidence':'BAD'}, {'comment':'a'*1001},
                    {'alternative_task_id':'DOES_NOT_EXIST'}, {'no_alternative_known':True},
                    {'dataset_hash':'b'*64}):
        with pytest.raises(psycopg.Error):submit(study,**changes)
    assert submit(study,label='NOT_RELEVANT',alternative_task_id=study['pairs'][1]['nice_task_id'])['status']=='saved'


def test_live_three_way_disagreement_and_skip(study):
    for person in range(1,7):rpc('register',person,**PROFILE)
    for i,label in enumerate(('DIRECTLY_RELEVANT','CONTEXT_DEPENDENT','NOT_RELEVANT','UNABLE_TO_ASSESS','DIRECTLY_RELEVANT','DIRECTLY_RELEVANT'),1):
        assert submit(study,label=label,person=i)['status']=='saved'
    rpc('register',7,**PROFILE)
    assert submit(study,person=7)['status']=='pair_complete'
    with psycopg.connect(DSN) as db:
        assert db.execute('select count(*) from annotations').fetchone()[0]==6


def test_concurrent_duplicates_and_target_enforcement(study):
    for person in range(1,11):rpc('register',person,**PROFILE)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results=list(pool.map(lambda _:submit(study),range(8)))
    assert sum(r['status']=='saved' for r in results)==1
    with ThreadPoolExecutor(max_workers=8) as pool:
        results=list(pool.map(lambda person:submit(study,person=person),range(2,11)))
    assert sum(r['status']=='saved' for r in results)==2
    with psycopg.connect(DSN) as db:
        assert db.execute('select count(*) from annotations').fetchone()[0]==3


def test_direct_table_access_and_administration_denied(study):
    for statement in ('select * from annotations','select * from contributors','select * from pairs',
                      'select * from study_private.config','select public.admin_snapshot()',
                      "select public.configure_study('malicious-replacement-secret-of-32-characters')",
                      "select public.bootstrap_study('{}'::jsonb)"):
        with pytest.raises(psycopg.Error),psycopg.connect(DSN) as db:
            db.execute('set local role anon');db.execute(statement)
    with psycopg.connect(DSN) as db:
        db.execute('set local role service_role')
        assert db.execute('select public.admin_snapshot()').fetchone()[0]['pairs']
        assert not db.execute("select has_table_privilege('service_role','public.annotations','UPDATE')").fetchone()[0]
        assert not db.execute("select has_table_privilege('service_role','public.annotations','DELETE')").fetchone()[0]


def test_signature_tampering_and_expiry(study):
    request=signed_request(SECRET,'register','a'*64,'community',PROFILE)
    tampered=request['request_text'].replace('community','verified')
    for text, signature in ((tampered,request['signature']), (request['request_text'],'0'*64)):
        with pytest.raises(psycopg.Error),psycopg.connect(DSN) as db:
            db.execute('set local role anon')
            db.execute('select public.study_call(%s,%s)',(text,signature))
    expired=json.loads(request['request_text']);expired['expires']=int(time.time())-10
    text=json.dumps(expired)
    signature=hmac.new(SECRET.encode(),text.encode(),hashlib.sha256).hexdigest()
    with pytest.raises(psycopg.Error),psycopg.connect(DSN) as db:
        db.execute('set local role anon');db.execute('select public.study_call(%s,%s)',(text,signature))


def test_dataset_change_rejected_and_original_votes_preserved(study):
    rpc('register',**PROFILE);submit(study)
    changed={**study,'dataset_hash':'b'*64}
    with pytest.raises(psycopg.Error),psycopg.connect(DSN) as db:
        db.execute('select public.bootstrap_study(%s)',(Jsonb(changed),))
    with psycopg.connect(DSN) as db:
        assert db.execute('select count(*) from annotations').fetchone()[0]==1


def test_production_ui_retry_after_committed_response_loss(study,monkeypatch):
    import httpx
    import streamlit as st
    from streamlit.testing.v1 import AppTest
    import src.data_loader as loader
    monkeypatch.setenv('DEMO_MODE','false')
    monkeypatch.setenv('SUPABASE_URL','https://example.supabase.co')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY','anon-integration-key')
    monkeypatch.setenv('ANONYMIZATION_SECRET',SECRET)
    monkeypatch.setenv('AUTH_MODE','public')
    monkeypatch.setattr(loader,'load_dataset',lambda:study)
    st.cache_data.clear()
    drop={'next_submit':True}
    def bridge(url,*,json,headers,timeout):
        assert headers['apikey']=='anon-integration-key'
        with psycopg.connect(DSN) as db:
            db.execute('set local role anon')
            result=db.execute('select public.study_call(%s,%s)',(json['request_text'],json['signature'])).fetchone()[0]
        if '"action":"submit"' in json['request_text'] and drop['next_submit']:
            drop['next_submit']=False
            raise httpx.ReadTimeout('Simulated response loss after commit')
        return httpx.Response(200,json=result,request=httpx.Request('POST',url))
    monkeypatch.setattr(httpx,'post',bridge)
    path=Path(__file__).resolve().parents[1]/'app.py'
    at=AppTest.from_file(str(path),default_timeout=20).run()
    for box in at.selectbox:box.select(box.options[0])
    at.checkbox[0].check()
    next(b for b in at.button if b.label=='Start annotating').click().run()
    assert not at.exception
    first=at.session_state['current_pair']['pair_id']
    at.radio[0].set_value('DIRECTLY_RELEVANT')
    at.radio[1].set_value('HIGH')
    at.text_area[0].set_value('Preserved answer')
    next(b for b in at.button if b.label=='Submit and continue').click().run()
    assert at.error
    assert at.session_state['current_pair']['pair_id']==first
    assert at.text_area[0].value=='Preserved answer'
    next(b for b in at.button if b.label=='Submit and continue').click().run()
    assert not at.exception
    assert at.session_state['session_count']==1
    assert at.session_state['current_pair']['pair_id']!=first
    with psycopg.connect(DSN) as db:
        assert db.execute('select count(*) from annotations').fetchone()[0]==1
    st.cache_data.clear()
