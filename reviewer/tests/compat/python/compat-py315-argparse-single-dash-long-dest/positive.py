import argparse


def cli():
    p = argparse.ArgumentParser()
    # ruleid: compat-py315-argparse-single-dash-long-dest
    p.add_argument("-f", "-foo")
    return p
