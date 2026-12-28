import json
from pathlib import Path
import tempfile
import time
import unittest
from quota import Quotas
from metrics import user_connections
from vpn.hook import client_platform

class ConnectionMetadataTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'db'
        self.q=Quotas(str(self.path))
        self.q.create_user('alice',1000,30,max_connections=2)

    def test_allowlisted_os_never_collects_raw_info_or_guesses_model(self):
        self.assertEqual(client_platform({'peer_info':'IV_VER=3.0\nIV_PLAT=android\nUV_MODEL=private-phone'}),'android')
        self.assertEqual(client_platform({'IV_PLAT':'win'}),'windows')
        self.assertIsNone(client_platform({'IV_PLAT':'<script>private phone</script>'}))
        self.assertIsNone(client_platform({}))

    def test_admitted_only_metadata_and_cleanup(self):
        now=int(time.time())
        q=self.q
        q.vpn_connect('alice','192.0.2.1:1234',now=now,platform='android')
        q.vpn_connect('alice','tcp@[2001:db8::1]:2345',now=now,platform='ios')
        details=q.connection_details([('alice','192.0.2.1:1234',0,0),('alice','tcp@[2001:db8::1]:2345',0,0),('alice','192.0.2.1:9999',0,0)])
        self.assertEqual(len(details),2)
        self.assertEqual(details[0]['platform'],'android')
        self.assertEqual(details[1]['ip'],'2001:db8::1')
        self.assertEqual(details[1]['transport'],'tcp')
        self.assertNotIn('peer_info',json.dumps(details))
        q.vpn_account('alice','192.0.2.1:1234',0,0,final=True)
        self.assertEqual(q.connection_details([('alice','192.0.2.1:1234',0,0)]),[])
        with q._db() as db:
            self.assertIsNone(db.execute("SELECT platform FROM sessions WHERE id='alice|192.0.2.1:1234'").fetchone()[0])
        q.set_enabled('alice',False)
        self.assertEqual(q.connection_details([('alice','tcp@[2001:db8::1]:2345',0,0)]),[])

    def test_snapshot_scoping_staleness_and_schema_allowlist(self):
        snapshot=Path(self.tmp.name)/'online.json'
        entry=dict(name='alice',ip='192.0.2.1',port=1234,transport='udp',platform='android',connected_at=99,secret='must-not-leak')
        snapshot.write_text(json.dumps(dict(updated_at=100,connections=[entry,{**entry,'name':'bob'}])))
        result=user_connections(snapshot,'alice',101)
        self.assertEqual(len(result['connections']),1)
        self.assertNotIn('secret',result['connections'][0])
        self.assertIsNone(user_connections(snapshot,'alice',116))
        snapshot.write_text(json.dumps(dict(updated_at=100,users=['alice'])))
        self.assertIsNone(user_connections(snapshot,'alice',101))
