"""ADR-0006: optional stdlib Sentry reporter. Fake opener only; no network."""
import json
import threading
import unittest
from pathlib import Path
from unittest import mock

from posture_monitor import run as run_module
from posture_monitor import sentry

PUBLIC_KEY = 'cd' * 16
DSN = f'https://{PUBLIC_KEY}@sentry.test.invalid/42'
ROOT = Path(__file__).resolve().parents[1]


class FakeResponse:
    def __init__(self, status=200):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def read(self, *_args):
        return b'{"id":"x"}'

    def getcode(self):
        return self.status


class FakeOpener:
    """Records every request instead of sending it."""

    def __init__(self, status=200, error=None):
        self.status, self.error, self.requests = status, error, []
        self.sent = threading.Event()

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        self.sent.set()
        if self.error is not None:
            raise self.error
        return FakeResponse(self.status)

    def events(self):
        return [json.loads(request.data.split(b'\n')[2]) for request, _t in self.requests]


def factory(opener, lines, extra_env=None):
    def make(service, env):
        return sentry.from_env(service, {**env, **(extra_env or {})}, opener=opener, log=lines.append)
    return make


class DsnParsing(unittest.TestCase):
    def test_envelope_url(self):
        self.assertEqual(sentry.parse_dsn(DSN).envelope_url, 'https://sentry.test.invalid/api/42/envelope/')
        self.assertEqual(sentry.parse_dsn(f'https://{PUBLIC_KEY}@s.test.invalid:9000/p/7').envelope_url,
                         'https://s.test.invalid:9000/p/api/7/envelope/')

    def test_bad_dsns_are_rejected_without_echoing_the_value(self):
        for value in ('nope', f'http://{PUBLIC_KEY}@sentry.test.invalid/42', 'https://sentry.test.invalid/42',
                      f'https://{PUBLIC_KEY}@sentry.test.invalid/abc'):
            with self.assertRaises(sentry.DsnError) as ctx:
                sentry.parse_dsn(value)
            self.assertNotIn(PUBLIC_KEY, str(ctx.exception))


class FromEnv(unittest.TestCase):
    def test_off_without_dsn(self):
        lines = []
        self.assertIsNone(sentry.from_env('platform-posture-monitor', {'SENTRY_DSN': ''}, log=lines.append))
        self.assertEqual(lines, [])

    def test_enabled_once_with_environment_and_release(self):
        lines = []
        rep = sentry.from_env('platform-posture-monitor',
                              {'SENTRY_DSN': DSN, 'GITHUB_ACTIONS': 'true', 'GITHUB_SHA': 'c0ffee'},
                              opener=FakeOpener(), log=lines.append)
        self.assertEqual(lines, ['sentry: enabled for platform-posture-monitor'])
        self.assertEqual((rep.environment, rep.release), ('production', 'c0ffee'))


class Envelope(unittest.TestCase):
    def test_shape_auth_and_frames(self):
        opener, lines = FakeOpener(), []
        rep = sentry.from_env('platform-posture-monitor', {'SENTRY_DSN': DSN}, opener=opener, log=lines.append)
        secret_local = 'local-secret-value'  # noqa: F841 - must not appear in the event
        try:
            raise ValueError('state is empty')
        except ValueError as exc:
            self.assertTrue(rep.capture_exception(exc, tags={'job': 'posture-monitor'}))
        (request, timeout), = opener.requests
        self.assertEqual(request.full_url, 'https://sentry.test.invalid/api/42/envelope/')
        self.assertLessEqual(timeout, 5)
        self.assertEqual(request.get_header('X-sentry-auth'),
                         f'Sentry sentry_version=7, sentry_key={PUBLIC_KEY}, '
                         'sentry_client=platform-posture-monitor/1.0')
        header, item, payload = request.data.split(b'\n')[:3]
        event = json.loads(payload)
        self.assertEqual(json.loads(header)['event_id'], event['event_id'])
        self.assertEqual(json.loads(item), {'type': 'event', 'content_type': 'application/json',
                                            'length': len(payload)})
        self.assertEqual((event['platform'], event['level']), ('python', 'error'))
        value = event['exception']['values'][0]
        self.assertEqual((value['type'], value['value']), ('ValueError', 'state is empty'))
        self.assertTrue(all(set(f) == {'filename', 'function', 'lineno', 'in_app'}
                            for f in value['stacktrace']['frames']))
        self.assertNotIn('local-secret-value', request.data.decode())
        self.assertNotIn("raise ValueError", request.data.decode())

    def test_failed_send_is_logged_once_and_never_raises(self):
        lines = []
        rep = sentry.from_env('platform-posture-monitor', {'SENTRY_DSN': DSN},
                              opener=FakeOpener(error=OSError('sentry.test.invalid refused')), log=lines.append)
        lines.clear()
        self.assertFalse(rep.capture_message('one'))
        self.assertFalse(rep.capture_message('two'))
        self.assertEqual(lines, ['sentry: send failed (OSError); event dropped, later failures are not logged'])


class Sanitizing(unittest.TestCase):
    def test_credentials_hosts_and_urls_are_removed(self):
        bot = '123456789:' + 'AAH' + 'x' * 30
        text = (f'POST https://api.telegram.org/bot{bot}/sendMessage failed for vault.bookchaowalit.com '
                f'key={"k" * 20} account 0123456789abcdef0123456789abcdef bucket \'posture-monitor\'')
        clean = sentry.sanitize(text)
        for leaked in (bot, 'telegram', 'vault', 'bookchaowalit', 'k' * 20, '0123456789abcdef', 'posture-monitor'):
            self.assertNotIn(leaked, clean)


class Cli(unittest.TestCase):
    def test_exception_that_ends_the_run_is_reported_and_reraised(self):
        opener, lines = FakeOpener(), []

        def crash(_argv=None):
            raise RuntimeError('unexpected answer from https://api.cloudflare.com/client/v4/zones/abc123')

        with mock.patch.object(run_module, 'main', side_effect=crash), self.assertRaises(RuntimeError):
            run_module.cli([], env={'SENTRY_DSN': DSN}, reporter_factory=factory(opener, lines))
        self.assertEqual(lines, ['sentry: enabled for platform-posture-monitor'])
        event, = opener.events()
        value = event['exception']['values'][0]
        self.assertEqual((value['type'], value['value']), ('RuntimeError', 'unexpected answer from <url>'))
        self.assertEqual(value['mechanism'], {'type': 'generic', 'handled': False})
        self.assertEqual(event['tags'], {'service': 'platform-posture-monitor', 'job': 'posture-monitor'})
        self.assertNotIn('cloudflare', json.dumps(event))

    def test_exit_codes_and_systemexit_are_not_reported(self):
        opener, lines = FakeOpener(), []
        with mock.patch.object(run_module, 'main', return_value=2):
            self.assertEqual(run_module.cli([], env={'SENTRY_DSN': DSN}, reporter_factory=factory(opener, lines)), 2)
        with mock.patch.object(run_module, 'main', side_effect=SystemExit(2)), self.assertRaises(SystemExit):
            run_module.cli([], env={'SENTRY_DSN': DSN}, reporter_factory=factory(opener, lines))
        self.assertEqual(opener.requests, [])

    def test_off_without_dsn_sends_nothing(self):
        opener, lines = FakeOpener(), []
        with mock.patch.object(run_module, 'main', side_effect=RuntimeError('x')), self.assertRaises(RuntimeError):
            run_module.cli([], env={}, reporter_factory=factory(opener, lines))
        self.assertEqual((opener.requests, lines), ([], []))

    def test_failed_send_keeps_the_original_exception(self):
        lines = []
        with mock.patch.object(run_module, 'main', side_effect=KeyError('x')), self.assertRaises(KeyError):
            run_module.cli([], env={'SENTRY_DSN': DSN},
                           reporter_factory=factory(FakeOpener(error=OSError('down')), lines))
        self.assertIn('sentry: send failed (OSError); event dropped, later failures are not logged', lines)


class Workflow(unittest.TestCase):
    def test_posture_step_passes_the_optional_dsn(self):
        text = (ROOT / '.github/workflows/posture.yml').read_text()
        self.assertIn('SENTRY_DSN: ${{ secrets.SENTRY_DSN }}', text)
        self.assertIn('python -m posture_monitor', text)
        self.assertIn('sys.exit(cli())', (ROOT / 'posture_monitor/__main__.py').read_text())


if __name__ == '__main__':
    unittest.main()
