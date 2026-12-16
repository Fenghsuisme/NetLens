import argparse


def cli():
    p = argparse.ArgumentParser()
    p.add_argument("-f", "--foo")
    p.add_argument("-g", "-goo", dest="g")
    return p
