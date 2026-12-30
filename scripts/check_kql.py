"""Offline equivalence check for the tiny KQL predicate subset used in this lab.

NOT a Kusto compiler/runtime. Reads real query text, supports boolean groups,
case-sensitive ==, case-insensitive =~ / in~ / contains, and the fixed 1d lookback.
Rejects unknown syntax. Tenant compilation and execution remain separate work.
"""
import datetime as dt
import json
import ntpath
from pathlib import Path
import re
from build_kql_tests import ROOT, query_filters

TOKEN=re.compile(r'\s*("(?:\\.|[^"\\])*"|in~|==|=~|[A-Za-z_][A-Za-z0-9_]*|[(),])')
FIELDS={'ActionType','FileName','ProcessCommandLine'}

class Predicate:
    def __init__(self,text):
        self.tokens=[];pos=0
        while pos<len(text):
            m=TOKEN.match(text,pos)
            if not m:raise ValueError('Unsupported KQL predicate syntax')
            self.tokens.append(m.group(1));pos=m.end()
        self.i=0;self.ast=self.parse_or()
        if self.i!=len(self.tokens):raise ValueError('Unexpected KQL token')
    def peek(self):return self.tokens[self.i] if self.i<len(self.tokens) else None
    def take(self,expected=None):
        t=self.peek()
        if t is None or expected is not None and t!=expected:raise ValueError('Unexpected KQL structure')
        self.i+=1;return t
    def parse_or(self):
        node=self.parse_and()
        while self.peek()=='or':self.take();node=('or',node,self.parse_and())
        return node
    def parse_and(self):
        node=self.parse_primary()
        while self.peek()=='and':self.take();node=('and',node,self.parse_primary())
        return node
    def string(self):
        token=self.take()
        if not token.startswith('"'):raise ValueError('Expected quoted KQL string')
        return json.loads(token)
    def parse_primary(self):
        if self.peek()=='(':
            self.take();node=self.parse_or();self.take(')');return node
        field=self.take()
        if field not in FIELDS:raise ValueError('Unsupported KQL field')
        op=self.take()
        if op=='in~':
            self.take('(');values=[self.string()]
            while self.peek()==',':self.take();values.append(self.string())
            self.take(')');return (op,field,values)
        if op not in ['==','=~','contains']:raise ValueError('Unsupported KQL operator')
        return (op,field,self.string())
    def matches(self,event):
        def visit(node):
            op,left,right=node
            if op=='and':return visit(left) and visit(right)
            if op=='or':return visit(left) or visit(right)
            value=event.get(left) or ''
            if not isinstance(value,str):return False
            if op=='==':return value==right
            if op=='=~':return value.casefold()==right.casefold()
            if op=='in~':return value.casefold() in [s.casefold() for s in right]
            if op=='contains':return right.casefold() in value.casefold()
            raise ValueError('Unsupported AST node')
        return visit(self.ast)

def mapped_event(event):
    return {'Timestamp':event['UtcTime'],'ActionType':'ProcessCreated' if event.get('_logsource')=={'product':'windows','category':'process_creation'} else 'NonProcessSource',
            'FileName':ntpath.basename(event.get('Image') or ''),'ProcessCommandLine':event.get('CommandLine') or ''}

def query_matches(query,event,clock):
    filters=query_filters(query)
    timestamp=dt.datetime.fromisoformat(event['Timestamp'].replace('Z','+00:00'))
    return timestamp>=clock-dt.timedelta(days=1) and all(Predicate(f).matches(event) for f in filters[1:])

def check():
    catalog=json.loads((ROOT/'fixtures/rule_catalog.json').read_text())
    cases=[json.loads(s) for s in (ROOT/'fixtures/cases.jsonl').read_text().splitlines() if s.strip()]
    clock=dt.datetime(2026,12,30,12,tzinfo=dt.timezone.utc)
    results=[]
    for query in sorted((ROOT/'kql').glob('*.kql')):
        for case in cases:
            actual=query_matches(query,mapped_event(case['event']),clock)
            expected=catalog[query.stem]['id'] in case['expected_rule_ids']
            results.append({'query':query.name,'case_id':case['case_id'],'expected':expected,'local_predicate_match':actual,'passed':actual==expected})
    return {'scope':'Offline KQL predicate-subset equivalence only; NOT Kusto compilation or tenant execution',
            'queries':5,'fixture_cases':len(cases),'comparisons':len(results),'passed':sum(r['passed'] for r in results),'failed':sum(not r['passed'] for r in results),
            'live_kql_execution':'not_run','results':results}

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--write-evidence',action='store_true');args=p.parse_args()
    result=check()
    if args.write_evidence:(ROOT/'evidence/kql-offline-checks.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k!='results'},indent=2))
    raise SystemExit(1 if result['failed'] else 0)
