import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))
from capsight_live import main


class SelfTest(unittest.TestCase):
    def test_chain_without_privileges(self):
        """The whole pipeline (services, stream, window, security checks) against a replayed capture."""
        self.assertEqual(main.main(['--self-test']), 0)


if __name__ == '__main__':
    unittest.main()
