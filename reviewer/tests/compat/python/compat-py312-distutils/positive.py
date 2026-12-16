# ruleid: compat-py312-distutils
from distutils.version import LooseVersion
# ruleid: compat-py312-distutils
import distutils.util

def newer(a, b):
    return LooseVersion(a) > LooseVersion(b) and distutils.util.strtobool('yes')
