"""Exact Linux x86_64 9600 8N1 encodings, including explicit CIBAUD."""
import termios as t

FLAGS = t.CLOCAL | t.CREAD | t.CS8 | t.B9600
RAW = (0, 0, FLAGS, 0, t.B9600, t.B9600)
EXPLICIT = (0, 0, FLAGS | (t.B9600 << 16), 0, t.B9600, t.B9600)


def matches(actual):
    return (tuple(actual[:6]) in (RAW, EXPLICIT)
            and all(actual[6][idx] == 0 for idx in (t.VMIN, t.VTIME)))
