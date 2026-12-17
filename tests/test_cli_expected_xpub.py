import pytest
from click.testing import CliRunner

from ckcc import cli
from ckcc.protocol import CCProtocolPacker


XPUB_ANCHOR = (
    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2g"
    "Z29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
)


class FakeDevice:
    def __init__(self, *, mitm_error=None):
        self.mitm_error = mitm_error
        self.master_xpub = XPUB_ANCHOR
        self.calls = []
        self.closed = False

    def check_mitm(self, expected_xpub=None, sig=None):
        self.calls.append(('check_mitm', expected_xpub))
        if self.mitm_error is not None:
            raise self.mitm_error

    def send_recv(self, msg, **kws):
        self.calls.append(('send_recv', msg))
        if msg == CCProtocolPacker.hsm_status():
            return '{"active": false}'
        return "bc1qexampleaddress"

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def reset_cli_globals(monkeypatch):
    monkeypatch.setattr(cli, 'force_serial', None)
    monkeypatch.setattr(cli, 'force_plaintext', False)
    monkeypatch.setattr(cli, 'force_expected_xpub', None)


def test_expected_xpub_used_on_mitm_command(monkeypatch):
    dev = FakeDevice()
    monkeypatch.setattr(cli, 'ColdcardDevice', lambda **kws: dev)

    res = CliRunner().invoke(cli.main, ['--expected-xpub', XPUB_ANCHOR, 'hsm'])

    assert res.exit_code == 0, res.output
    assert dev.calls[0] == ('check_mitm', XPUB_ANCHOR)
    assert [c for c in dev.calls if c[0] == 'check_mitm'] == [('check_mitm', XPUB_ANCHOR)]
    assert dev.closed


def test_expected_xpub_failure_aborts_mitm_command_and_closes(monkeypatch):
    dev = FakeDevice(mitm_error=RuntimeError("Possible active MiTM attack in progress!"))
    monkeypatch.setattr(cli, 'ColdcardDevice', lambda **kws: dev)

    res = CliRunner().invoke(cli.main, ['--expected-xpub', XPUB_ANCHOR, 'hsm'])

    assert res.exit_code != 0
    assert isinstance(res.exception, RuntimeError)
    assert dev.calls == [('check_mitm', XPUB_ANCHOR)]
    assert dev.closed


def test_expected_xpub_not_called_on_non_mitm_command(monkeypatch):
    dev = FakeDevice()
    monkeypatch.setattr(cli, 'ColdcardDevice', lambda **kws: dev)

    res = CliRunner().invoke(cli.main, ['--expected-xpub', XPUB_ANCHOR, 'addr', '-q'])

    assert res.exit_code == 0, res.output
    assert all(name != 'check_mitm' for name, _ in dev.calls)
    assert dev.closed


def test_mitm_command_without_expected_xpub_passes_none(monkeypatch):
    dev = FakeDevice()
    monkeypatch.setattr(cli, 'ColdcardDevice', lambda **kws: dev)

    res = CliRunner().invoke(cli.main, ['hsm'])

    assert res.exit_code == 0, res.output
    assert dev.calls[0] == ('check_mitm', None)
    assert dev.closed


def test_expected_xpub_with_plaintext_rejected(monkeypatch):
    opened = []
    monkeypatch.setattr(cli, 'ColdcardDevice', lambda **kws: opened.append(kws))

    res = CliRunner().invoke(cli.main, ['--plaintext', '--expected-xpub', XPUB_ANCHOR, 'hsm'])

    assert res.exit_code != 0
    assert "--expected-xpub cannot be used with --plaintext" in res.output
    assert not opened
