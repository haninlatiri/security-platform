import io
import json
import os
import tempfile
import unittest

TEMP = tempfile.TemporaryDirectory()
os.environ['PLATFORM_DATA'] = TEMP.name
os.environ['PLATFORM_API_KEY'] = 'test-key-' + 'x'*40
from fastapi.testclient import TestClient
from platform_app.api import app
from scripts.evaluate import evaluate
from pathlib import Path


class PlatformTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.auth = {'X-API-Key':os.environ['PLATFORM_API_KEY']}

    def test_authentication_and_validation(self):
        self.assertEqual(self.client.get('/scans').status_code,401)
        self.assertEqual(self.client.post('/scans',headers=self.auth,json={'tools':['shell']}).status_code,422)
        self.assertEqual(self.client.post('/scans',headers=self.auth,json={'target':'benchmark','revision':'a'*40}).status_code,422)

    def test_snapshot_is_immutable_and_filenames_are_restricted(self):
        revision = '1'*40
        path = '/snapshots/' + revision
        files = {'app.js':'console.log(1);','package.json':'{}','package-lock.json':'{}'}
        self.assertEqual(self.client.put(path,headers=self.auth,json=files).status_code,200)
        self.assertEqual(self.client.put(path,headers=self.auth,json=files).status_code,200)
        files['app.js']='console.log(2);'
        self.assertEqual(self.client.put(path,headers=self.auth,json=files).status_code,409)
        self.assertEqual(self.client.put('/snapshots/'+'2'*40,headers=self.auth,json={'../escape':'x'}).status_code,422)
        self.assertEqual(self.client.put('/snapshots/../../escape',headers=self.auth,json=files).status_code,404)
        self.assertEqual(self.client.put('/snapshots/'+'3'*40,headers=self.auth,content=b'x'*2_000_001).status_code,413)

    def test_metrics_account_for_false_negatives_and_false_positives(self):
        folder=Path(TEMP.name)
        source=folder/'app.js'
        source.write_text('// CASE: vulnerable ; vulnerable\nx();\n// CASE: benign ; benign\ny();\n')
        report=folder/'semgrep.json'
        report.write_text(json.dumps({'errors':[],'results':[{'path':'/src/app.js','start':{'line':4},'check_id':'test'}]}))
        result=evaluate(report,source)
        self.assertEqual((result['TP'],result['FP'],result['FN'],result['TN']),(0,1,1,0))
        self.assertEqual(result['recall'],0)


if __name__ == '__main__':
    unittest.main()
