from collections import Counter
from pathlib import Path
import hashlib
import json
import random
import csv

import krippendorff
import numpy as np
import pytest

from src.consensus import summarize, agreement, LABELS
from src.data_loader import load_dataset, public_pair, PUBLIC_FIELDS, DEFAULT_AUDIT
from src.queue_manager import select_pair
from src.security import identity, new_recovery_code, signed_request, password_hash, verify_password
from src.ui import alternative_visible
from src.reports import public_release, reports


def pair(id, group="AI_UNCERTAIN", **extra):
    return {"pair_id": id, "prelabel": group, **extra}


def test_real_data_immutable_and_pair_ids_unique():
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in DEFAULT_AUDIT.glob('*.csv')}
    data = load_dataset()
    assert len(data['pairs']) == 500
    assert len({p['pair_id'] for p in data['pairs']}) == 500
    assert len(data['tasks']) == 962
    assert list(data['tasks']) == sorted(data['tasks'])
    assert Counter(p['prelabel'] for p in data['pairs']) == {'AI_UNCERTAIN':29,'AI_RELEVANT':113,'AI_NOT_RELEVANT':358}
    assert before == {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in before}
    assert load_dataset()['dataset_hash'] == data['dataset_hash']


def test_public_projection_excludes_every_hidden_field():
    p = load_dataset()['pairs'][0]
    assert set(public_pair(p)) == set(PUBLIC_FIELDS)
    assert not set(public_pair(p)) & {'prelabel','similarity','candidate_rank','is_control','control_label','model_disagreement'}


def test_sampling_distribution_and_reproducibility():
    pairs = [pair('u'),pair('r','AI_RELEVANT'),pair('n','AI_NOT_RELEVANT')]
    counts = Counter(select_pair(pairs, {}, set(), i)['prelabel'] for i in range(10000))
    for group, weight in [('AI_UNCERTAIN',.7),('AI_RELEVANT',.15),('AI_NOT_RELEVANT',.15)]:
        assert abs(counts[group]/10000-weight)<.015
    assert select_pair(pairs, {}, set(), 'seed') == select_pair(pairs, {}, set(), 'seed')
    assert select_pair(pairs, {}, {'u','r'}, 1)['pair_id'] == 'n'
    assert select_pair(pairs, {}, {'u','r','n'}, 1) is None


def test_least_valid_before_all_other_priorities():
    pairs = [pair('a', candidate_rank=1, model_disagreement=True), pair('b', candidate_rank=9)]
    counts = {'a':{'DIRECTLY_RELEVANT':1}}
    assert select_pair(pairs, counts, set(), 0)['pair_id']=='b'
    assert select_pair(pairs, {}, set(), 0)['pair_id']=='a'
    assert select_pair([pair('a'),pair('b',model_disagreement=True)], {}, set(), 0)['pair_id']=='b'
    assert select_pair([pair('a',threshold_distance=.1),pair('b',threshold_distance=.01)], {}, set(), 0)['pair_id']=='b'


def test_abstentions_and_escalation():
    a,b,c,skip=LABELS
    assert summarize([a,a,b,skip,skip])==summarize([a,a,b])
    assert summarize([a,a,b])['target']==3
    assert summarize([a,a,b])['consensus_label']==a
    assert summarize([a,b,c])['target']==5
    assert not summarize([a,b,c,a])['complete']
    assert summarize([a,b,c,a,a])['consensus_label']==a
    assert summarize([a,b,c,a,b])['unresolved']
    assert summarize([skip]*8)['valid_count']==0
    assert not summarize([skip]*8)['complete']
    assert select_pair([pair('a')], {'a':{a:2,b:1}},set(),0) is None


def test_optional_columns(tmp_path):
    data = load_dataset()
    original = list(csv.DictReader((DEFAULT_AUDIT/'attack_nice_candidates.csv').open()))[:2]
    fields=['case_id','attack_id','attack_name','attack_description','attack_tactics','nice_task_id','nice_task_description']
    with (tmp_path/'attack_nice_candidates.csv').open('w') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');writer.writeheader();writer.writerows(original)
    loaded=load_dataset(audit_dir=tmp_path, threshold=None)
    assert len(loaded['pairs'])==2
    assert all(p['candidate_rank'] is None and p['threshold_distance'] is None and p['prelabel']=='AI_UNCERTAIN' for p in loaded['pairs'])


def test_identity_signing_and_admin_password():
    secret='s'*40
    code=new_recovery_code()
    assert identity(secret,code=code)==identity(secret,code=code)
    assert identity(secret,issuer='a',subject='sub')!=identity(secret,issuer='b',subject='sub')
    assert 'sub' not in identity(secret,issuer='a',subject='sub')
    with pytest.raises(ValueError):identity(secret,code='bad')
    a=signed_request(secret,'state','a'*64,'community',{'dataset_hash':'x'})
    b=signed_request(secret,'submit','a'*64,'community',{'dataset_hash':'x'})
    assert a['signature']!=b['signature']
    hashed=password_hash('a long private password')
    assert verify_password('a long private password',hashed)
    assert not verify_password('wrong',hashed)
    assert not verify_password('wrong','malformed')


def test_alternative_condition():
    assert alternative_visible('NOT_RELEVANT')
    assert not any(alternative_visible(v) for v in (None, 'DIRECTLY_RELEVANT','CONTEXT_DEPENDENT','UNABLE_TO_ASSESS'))


def test_alpha_matches_reference_with_missing_and_variable_raters():
    random.seed(8)
    for _ in range(20):
        units=[[random.choice(LABELS[:3]) for _ in range(random.randint(2,5))] for _ in range(12)]
        matrix=np.full((5,12),np.nan)
        for j, unit in enumerate(units):
            for i,label in enumerate(unit):matrix[i,j]=LABELS.index(label)
        expected=krippendorff.alpha(reliability_data=matrix,level_of_measurement='nominal')
        assert agreement(units)['krippendorff_alpha']==pytest.approx(expected)
    assert agreement([['NOT_RELEVANT']])['krippendorff_alpha'] is None
    assert agreement([['NOT_RELEVANT']*3]*2)['krippendorff_alpha'] is None


def test_public_release_has_no_individual_data():
    p={**pair('x'), 'attack_id':'T1','nice_task_id':'T2','dataset_hash':'d','is_control':False}
    snapshot={'pairs':[p], 'contributors':[{'id':'private-id','contributor_group':'community','professional_profile':'Student'}],
              'annotations':[{'pair_id':'x','dataset_hash':'d','contributor_group':'community','human_label':'NOT_RELEVANT',
                'confidence':'HIGH','contributor_id':'private-id','comment':'private-comment',
                'alternative_task_id':'T3','sampling_seed':'private-seed','created_at':'private-timestamp'}]}
    release=json.dumps(public_release(snapshot))
    for value in ('private-id','private-comment','private-seed','private-timestamp','Student','alternative_task_id'):
        assert value not in release
    assert reports(snapshot)['summary']['responses']==1
    assert len(reports(snapshot)['alternative_suggestions'])==1
