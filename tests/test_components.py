import tempfile
import unittest
from pathlib import Path

from ai_detector import RansomwareAIDetector
from enhancement_3_honeypot.honeypot_manager import HoneypotManager
from enhancement_4_threat_feed.threat_feed_db import ThreatDatabase
from enhancement_4_threat_feed.threat_matcher import ThreatMatcher
from enhancement_5_blockchain_awareness.blockchain_ledger import BlockchainLedger

class IntegratedComponentTests(unittest.TestCase):
    def test_ai_output_shape(self):
        with tempfile.TemporaryDirectory() as td:
            ai=RansomwareAIDetector(Path(td)/'model.pkl')
            ai.record_event('rename','copied_test_file.locked')
            out=ai.analyze_activity()
            self.assertIn(out['ai_prediction'], {'NORMAL','SUSPICIOUS','RANSOMWARE'})
            self.assertIn('confidence',out); self.assertEqual(len(out['features']),6)

    def test_honeypot_deploy_trigger_cleanup_is_scoped(self):
        with tempfile.TemporaryDirectory() as td:
            base=Path(td); keep=base/'keep.txt'; keep.write_text('keep')
            hp=HoneypotManager(); hp.deploy_honeypots(str(base))
            decoy=next(p for p in hp.honeypot_paths if Path(p).is_file())
            self.assertIsNotNone(hp.check_event(decoy,'MODIFIED'))
            hp.remove_honeypots()
            self.assertTrue(keep.exists()); self.assertFalse(Path(decoy).exists())

    def test_seeded_threat_hash_matches_offline(self):
        with tempfile.TemporaryDirectory() as td:
            db=ThreatDatabase(str(Path(td)/'intel.db')); matcher=ThreatMatcher(db=db)
            known='d9c0258dc7fe56f91665a3d75c04c59a35e76a086b6279f0fbdf5bc06df8b8d6'
            result=matcher.match_indicator(known,ioc_type='File Hash',context='unit test')
            self.assertIsNotNone(result); self.assertTrue(result.matched)

    def test_ledger_integrity(self):
        with tempfile.TemporaryDirectory() as td:
            ledger=BlockchainLedger(Path(td)/'ledger.jsonl')
            ledger.add_block('TEST_EVENT',{'test':True},severity='INFO',source='unit test')
            self.assertTrue(ledger.verify().ok)

if __name__=='__main__': unittest.main()
