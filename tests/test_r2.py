import io
import unittest
import urllib.error
from datetime import UTC, datetime
from unittest.mock import patch

from posture_monitor import r2
from posture_monitor.r2 import signed_request

NOW = datetime(2026, 11, 3, 1, 2, 3, tzinfo=UTC)


class Signing(unittest.TestCase):
    def req(self, method='GET', body=b''):
        return signed_request(method, 'https://acct.r2.cloudflarestorage.com', 'posture-monitor', 'state.json',
                              'AKID', 'SECRET', body=body, now=NOW)

    def test_url_and_scope(self):
        r = self.req()
        self.assertEqual(r.full_url, 'https://acct.r2.cloudflarestorage.com/posture-monitor/state.json')
        auth = r.get_header('Authorization')
        self.assertIn('Credential=AKID/20261103/auto/s3/aws4_request', auth)
        self.assertIn('SignedHeaders=host;x-amz-content-sha256;x-amz-date', auth)
        self.assertNotIn('SECRET', auth)

    def test_deterministic_and_body_bound(self):
        self.assertEqual(self.req().get_header('Authorization'), self.req().get_header('Authorization'))
        self.assertNotEqual(self.req('PUT', b'a').get_header('Authorization'),
                            self.req('PUT', b'b').get_header('Authorization'))
        self.assertIsNone(self.req().data)
        self.assertEqual(self.req('PUT', b'a').data, b'a')


class StateObject(unittest.TestCase):
    env = {
        'POSTURE_R2_ENDPOINT': 'https://r2.example.com',
        'POSTURE_R2_ACCESS_KEY_ID': 'fixture',
        'POSTURE_R2_SECRET_ACCESS_KEY': 'fixture',
    }

    def response(self, body, tag):
        response = io.BytesIO(body)
        response.headers = {'ETag': tag}
        return response

    def error(self, status):
        return urllib.error.HTTPError('https://r2.example.com/posture-monitor/state.json', status, 'fixture', {}, None)

    def test_checkpoint_and_final_write_sign_the_latest_etag(self):
        with patch.object(r2.urllib.request, 'urlopen', side_effect=[
            self.response(b'previous', '"old"'), self.response(b'', '"checkpoint"'),
            self.response(b'', '"final"'),
        ]) as request:
            store = r2.StateObject('state.json', self.env)
            self.assertEqual(store.read(), b'previous')
            store.write(b'checkpoint')
            store.write(b'final')
        puts = [call.args[0] for call in request.call_args_list[1:]]
        self.assertEqual([req.get_header('If-match') for req in puts], ['"old"', '"checkpoint"'])
        self.assertTrue(all('SignedHeaders=host;if-match;x-amz-' in req.get_header('Authorization') for req in puts))

    def test_a_404_creation_retries_a_rate_limit_without_dropping_the_condition(self):
        with (
            patch.object(r2.urllib.request, 'urlopen', side_effect=[
                self.error(404), self.error(429), self.response(b'', '"created"'),
            ]) as request,
            patch('time.sleep') as pause,
        ):
            store = r2.StateObject('state.json', self.env)
            self.assertIsNone(store.read())
            store.write(b'first checkpoint')
        pause.assert_called_once_with(1)
        puts = [call.args[0] for call in request.call_args_list[1:]]
        self.assertEqual([req.get_header('If-none-match') for req in puts], ['*', '*'])
        self.assertEqual([req.data for req in puts], [b'first checkpoint', b'first checkpoint'])

    def test_precondition_failure_stops_without_an_unconditional_retry(self):
        with patch.object(r2.urllib.request, 'urlopen', side_effect=[
            self.response(b'previous', '"stale"'), self.error(412),
        ]) as request:
            store = r2.StateObject('state.json', self.env)
            store.read()
            with self.assertRaises(urllib.error.HTTPError) as error:
                store.write(b'stale checkpoint')
        self.assertEqual(error.exception.code, 412)
        self.assertEqual(request.call_count, 2)


if __name__ == '__main__':
    unittest.main()
