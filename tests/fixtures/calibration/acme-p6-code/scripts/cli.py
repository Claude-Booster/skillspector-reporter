import argparse


class Rule:
    pass


def build():
    parser = argparse.ArgumentParser()
    parser.add_argument("--status", action="store_true", help="show rule counts")
    return parser


def make():
    return Rule()
