import unittest

class T(unittest.TestCase):
    def test_a(self):
        # ruleid: compat-py312-unittest-aliases
        self.assertEquals(1, 1)
        # ruleid: compat-py312-unittest-aliases
        self.assert_(True)
