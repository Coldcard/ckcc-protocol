import pytest
from struct import pack

from ckcc.client import ColdcardDevice
from ckcc.protocol import CCProtocolUnpacker, CCFramingError
from ckcc.utils import decode_xpub, pubkey_to_xfp


XP1 = 'Vpub5gsQnP4BMihrCenjzxwTU1XABz3bJMjj7pYCtZqbStLbSFYuraTxo96tPAAqKWnZ8SWVYP3PR9uJzjyddjFEX9Vvie4YTEnfNs5mn7WY51Y'
XP2 = 'Vpub5gsQnP4BMihrEMYnkd2fSVox4vmUSXUpPPnapUi3qFBaAxZ8E7LRAcfcY4UUq8nikrm788ZSGqyfBZ7XSCAadVFs2QJmw3FM9ivQHR7iLXs'


def start_device(xpub=XP1, fingerprint=None):
    if fingerprint is None:
        fingerprint = pubkey_to_xfp(decode_xpub(xpub)[0])
    dev = ColdcardDevice.__new__(ColdcardDevice)
    dev.ec_setup = lambda: bytes(range(64))
    dev.send_recv = lambda *a, **kw: (bytes(reversed(range(64))), fingerprint, xpub.encode())
    dev.ec_mult = lambda _: bytes(range(32))
    dev.aes_setup = lambda *a, **kw: None
    dev.start_encryption()
    return dev


def test_handshake_and_anchored_check_mitm():
    dev = start_device()
    dev.mitm_verify = lambda sig, xp: True
    dev.send_recv = lambda *a, **kw: bytes(65)
    dev.check_mitm(expected_xpub=XP1)


def test_handshake_fingerprint_mismatch():
    with pytest.raises(RuntimeError, match='fingerprint mismatch'):
        start_device(fingerprint=1)


def test_check_mitm_rejects_poisoned_xpub():
    dev = start_device()
    with pytest.raises(RuntimeError, match='master xpub mismatch'):
        dev.check_mitm(expected_xpub=XP2)


def test_decode_xpub_checksum():
    bad = XP1[:20] + ('1' if XP1[20] != '1' else '2') + XP1[21:]
    with pytest.raises(ValueError, match='checksum'):
        decode_xpub(bad)


def test_mypb_strict_lengths():
    xfp = pubkey_to_xfp(decode_xpub(XP1)[0])
    body = b'mypb' + pack('<64sII', bytes(range(64)), xfp, len(XP1)) + XP1.encode()
    assert CCProtocolUnpacker.mypb(body) == (bytes(range(64)), xfp, XP1.encode())

    with pytest.raises(CCFramingError):
        CCProtocolUnpacker.mypb(body[:-1])
    with pytest.raises(CCFramingError):
        CCProtocolUnpacker.mypb(body + b'x')
    with pytest.raises(CCFramingError):
        CCProtocolUnpacker.mypb(body[:70])
