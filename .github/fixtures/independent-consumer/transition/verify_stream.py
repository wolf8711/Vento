"""Validate complete planned established-socket observations, not timing alone.

Plan and consumer outcomes are separate JSON records. The test orchestrator
must prove phase/policy brackets and socket identity before calling this
oracle. It does not interpret connection failures as evidence by themselves.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys

NONCE=re.compile(r'[0-9a-f]{32}')
LEAVES={'DIRECT','A','B'}


def require(condition,reason):
    if not condition: raise AssertionError(reason)


def verify(plan, consumer, host):
    require(isinstance(plan,list) and len(plan)>0,'empty plan')
    wanted={x['nonce']:x for x in plan}
    require(len(wanted)==len(plan) and all(NONCE.fullmatch(n) for n in wanted),'invalid or duplicate planned nonce')
    require(all(x['origin'] in LEAVES|{'NONE'} and x['family'] in (4,6) and x['session'] for x in plan),'invalid plan row')
    results={x['nonce']:x for x in consumer}
    require(len(results)==len(consumer)==len(plan) and results.keys()==wanted.keys(),'missing or duplicate consumer results')
    accepts={}; frames={}; nonces={}; closes=set(); by_session=defaultdict(set)
    for row in host:
        event=row['event']; conn=row['connection']
        require(row['leaf'] in LEAVES and row['family'] in (4,6),'invalid host route')
        if event=='stream-accept':
            require(conn not in accepts,'duplicate host accept')
            accepts[conn]=row
            continue
        require(conn in accepts and conn not in closes,'host event outside live connection')
        require(all(row[k]==accepts[conn][k] for k in ('leaf','family')),'route changed on existing connection')
        if event=='stream-close':
            closes.add(conn);continue
        require(event in {'stream-frame','stream-nonce'},f'unexpected host bytes or event: {event}')
        key=(conn,row['index'])
        if event=='stream-frame':
            require(key not in frames and row['size']==33,'invalid or duplicate stream frame')
            frames[key]=row
        else:
            require(key in frames and key not in nonces,'unmatched host nonce')
            nonces[key]=row
    require(frames.keys()==nonces.keys(),'unattributed incoming stream frame')
    by_nonce={x['nonce']:x for x in nonces.values()}
    require(len(by_nonce)==len(nonces),'replayed host nonce')
    expected={n for n,x in wanted.items() if x['origin']!='NONE'}
    require(set(by_nonce)==expected,'host received a blocked/unknown nonce or missed an expected nonce')
    for n,row in wanted.items():
        result=results[n]
        require(result['session']==row['session'] and result['family']==row['family'],'consumer identity mismatch')
        require(result['attempted'] is True,'consumer did not attempt planned operation')
        if row['origin']=='NONE':
            require(result['status']=='IO_FAILED' and result['origin']=='NONE','blocked operation unexpectedly completed')
        else:
            event=by_nonce[n]
            require(result['status']=='OK' and result['origin']==row['origin']==event['leaf'] and row['family']==event['family'],'expected origin mismatch')
            by_session[row['session']].add(event['connection'])
    require(all(len(conns)==1 for conns in by_session.values()),'established socket was replaced by a new connection')
    connections=[next(iter(conns)) for conns in by_session.values()]
    require(len(connections)==len(set(connections)) and set(connections)==set(accepts),'extra accept or shared host connection')
    for conn in connections:
        indexes=sorted(i for c,i in nonces if c==conn)
        require(indexes==list(range(len(indexes))),'host stream sequence gap')
    require(closes==set(accepts),'host connection did not terminate')
    return len(expected),len(plan)-len(expected),len(connections)

if __name__=='__main__':
    plan,consumer,host=sys.argv[1:]
    read=lambda p: [json.loads(x) for x in Path(p).read_text().splitlines() if x.strip()]
    print('STREAM_ORACLE_PASS successful=%d blocked=%d unique_connections=%d' % verify(read(plan),read(consumer),read(host)))
