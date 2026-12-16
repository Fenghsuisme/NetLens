# ruleid: compat-py311-binhex
import binhex
import binascii

def enc(a, b):
    binhex.binhex(a, b)
