"""Build paste-and-run KQL fixtures from labelled synthetic cases.

Reads the actual hunting query filters, not a separately maintained predicate.
Does not execute KQL or submit anything to Microsoft.
"""
import json
import ntpath
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def query_filters(path):
    filters=[line.removeprefix('| where ').strip() for line in path.read_text().splitlines() if line.startswith('| where ')]
    if len(filters)!=4 or filters[0]!='Timestamp >= ago(lookback)':
        raise ValueError('Unexpected query structure; review fixture generator')
    return filters

def main():
    catalog=json.loads((ROOT/'fixtures/rule_catalog.json').read_text())
    cases=[json.loads(line) for line in (ROOT/'fixtures/cases.jsonl').read_text().splitlines() if line.strip()]
    for query in sorted((ROOT/'kql').glob('*.kql')):
        filters=query_filters(query)
        rows=[]
        for case in cases:
            event=case['event']
            source=event.get('_logsource',{})
            action='ProcessCreated' if source=={'category':'process_creation','product':'windows'} else 'NonProcessSource'
            cells=[json.dumps(case['case_id']),f"datetime({event['UtcTime']})",json.dumps(action),json.dumps(ntpath.basename(event.get('Image',''))),json.dumps(event.get('CommandLine') or ''),'true' if catalog[query.stem]['id'] in case['expected_rule_ids'] else 'false','true' if case['scenario_kind']=='benign_matching_context' else 'false']
            rows.append('    '+', '.join(cells))
        text='// Synthetic test data only. No telemetry ingestion or commands are executed.\n'
        text+='// Run the whole script in a KQL-capable editor. Expect 30 rows, all Passed=true.\n'
        text+='// Results have NOT been executed in a Microsoft tenant in this repository.\n'
        text+='let TestClock = datetime(2026-12-30T12:00:00Z);\n'
        text+='let TestData = datatable(CaseId:string, Timestamp:datetime, ActionType:string, FileName:string, ProcessCommandLine:string, Expected:bool, KnownBenign:bool)\n[\n'+',\n'.join(rows)+'\n];\n'
        text+='let Matched = TestData\n| where Timestamp >= TestClock - 1d\n'
        text+='\n'.join('| where '+f for f in filters[1:])+'\n'
        text+='| distinct CaseId\n| extend Actual = true;\n'
        text+='TestData\n| join kind=leftouter Matched on CaseId\n| extend Actual = coalesce(Actual, false)\n| extend Passed = Actual == Expected\n| project CaseId, Expected, Actual, Passed, KnownBenign\n| order by CaseId asc\n'
        (ROOT/'kql/tests'/f'{query.stem}.test.kql').write_text(text)
    print('Generated 5 self-contained synthetic KQL test queries (not executed).')

if __name__=='__main__':main()
