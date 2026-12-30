import datetime as dt
import json
from pathlib import Path
import sys
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from check_kql import Predicate,check,mapped_event,query_matches
from build_kql_tests import query_filters

class KqlOfflineTests(unittest.TestCase):
    def test_exact_fixture_expectations(self):
        result=check()
        self.assertEqual(result['comparisons'],150)
        self.assertEqual(result['passed'],150)
        self.assertEqual(result['live_kql_execution'],'not_run')
    def test_case_insensitive_operators(self):
        self.assertTrue(Predicate('FileName =~ "certutil.exe"').matches({'FileName':'CERTUTIL.EXE'}))
        self.assertTrue(Predicate('FileName in~ ("powershell.exe", "pwsh.exe")').matches({'FileName':'PWSH.EXE'}))
        self.assertTrue(Predicate('ProcessCommandLine contains " -enc "').matches({'ProcessCommandLine':'powershell -ENC QQBBAEEA'}))
    def test_equality_is_case_sensitive(self):
        self.assertFalse(Predicate('ActionType == "ProcessCreated"').matches({'ActionType':'processcreated'}))
    def test_boolean_precedence(self):
        p=Predicate('FileName =~ "a.exe" or FileName =~ "b.exe" and ProcessCommandLine contains "flag"')
        self.assertTrue(p.matches({'FileName':'a.exe','ProcessCommandLine':'nothing'}))
        self.assertFalse(p.matches({'FileName':'b.exe','ProcessCommandLine':'nothing'}))
    def test_lookback_boundary(self):
        query=ROOT/'kql/powershell_encoded.kql';clock=dt.datetime(2026,12,30,12,tzinfo=dt.timezone.utc)
        case=json.loads((ROOT/'fixtures/cases.jsonl').read_text().splitlines()[0])
        event=mapped_event(case['event']);event['Timestamp']='2026-12-29T12:00:00Z'
        self.assertTrue(query_matches(query,event,clock))
        event['Timestamp']='2026-12-29T11:59:59Z'
        self.assertFalse(query_matches(query,event,clock))
    def test_non_process_source(self):
        query=ROOT/'kql/powershell_encoded.kql';clock=dt.datetime(2026,12,30,12,tzinfo=dt.timezone.utc)
        case=json.loads((ROOT/'fixtures/cases.jsonl').read_text().splitlines()[0])
        event=mapped_event({**case['event'],'_logsource':{'product':'linux','category':'process_creation'}})
        self.assertFalse(query_matches(query,event,clock))
    def test_reject_unknown_syntax(self):
        for query in ['FileName has "pwsh"','UnknownField == "x"','FileName =~ "a.exe"; execute', 'FileName == "x" garbage']:
            with self.assertRaises(ValueError):Predicate(query)
    def test_query_schema_and_generated_test_filters(self):
        queries=list((ROOT/'kql').glob('*.kql'));self.assertEqual(len(queries),5)
        for query in queries:
            text=query.read_text();self.assertIn('DeviceProcessEvents\n',text)
            self.assertIn('Timestamp, DeviceId, DeviceName, ReportId',text)
            self.assertIn('// ATT&CK:',text);self.assertIn('// False-positive context:',text)
            test=(ROOT/'kql/tests'/(query.stem+'.test.kql')).read_text()
            for f in query_filters(query)[1:]:self.assertIn('| where '+f,test)
            self.assertIn('Expected:bool',test);self.assertIn('Actual == Expected',test)
            self.assertIn('NOT been executed',test)

if __name__=='__main__':unittest.main()
