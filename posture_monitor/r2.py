"""State object on R2 over the S3 API, signed with SigV4 using the standard library only (SPEC-001 R6).

    python -m posture_monitor.r2 get <key> <file>   # a missing object leaves <file> absent, exit 0
    python -m posture_monitor.r2 put <key> <file>
"""
import hashlib
import hmac
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from urllib.parse import quote, urlsplit

BUCKET = 'posture-monitor'


def _hmac(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def signed_request(method, endpoint, bucket, key, access_key, secret_key, body=b'', now=None, condition=None):
    now = now or datetime.now(UTC)
    amz_date, day = now.strftime('%Y%m%dT%H%M%SZ'), now.strftime('%Y%m%d')
    host = urlsplit(endpoint).netloc
    path = f'/{bucket}/{quote(key, safe="/")}'
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = {'host': host, 'x-amz-content-sha256': payload_hash, 'x-amz-date': amz_date}
    if condition is not None:
        name, value = condition
        headers[name.lower()] = value
    signed = ';'.join(sorted(headers))
    canonical = '\n'.join([method, path, '', *(f'{k}:{headers[k]}' for k in sorted(headers)), '', signed,
                           payload_hash])
    scope = f'{day}/auto/s3/aws4_request'
    to_sign = '\n'.join(['AWS4-HMAC-SHA256', amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = _hmac(_hmac(_hmac(_hmac(f'AWS4{secret_key}'.encode(), day), 'auto'), 's3'), 'aws4_request')
    signature = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    headers['Authorization'] = (f'AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, '
                                f'Signature={signature}')
    del headers['host']
    return urllib.request.Request(endpoint + path, data=body if method == 'PUT' else None, method=method,
                                  headers=headers)


def _credentials(key, env) -> tuple[str, str, str, str, str]:
    return (env['POSTURE_R2_ENDPOINT'], BUCKET, key, env['POSTURE_R2_ACCESS_KEY_ID'],
            env['POSTURE_R2_SECRET_ACCESS_KEY'])


def get_object(key, env):
    try:
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected -- signed request to the operator-configured R2 endpoint (CI secret POSTURE_R2_ENDPOINT), not request input
        with urllib.request.urlopen(signed_request('GET', *_credentials(key, env)), timeout=30) as resp:
            return resp.read(), resp.headers.get('ETag')
    except urllib.error.HTTPError as exc:
        exc.close()
        if exc.code == 404:
            return None, None
        raise


def put_object(key, data, env, condition=None):
    for attempt in range(2):
        req = signed_request('PUT', *_credentials(key, env), body=data, condition=condition)
        try:
            # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected -- signed request to the operator-configured R2 endpoint (CI secret POSTURE_R2_ENDPOINT), not request input
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.headers.get('ETag')
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code != 429 or attempt:
                raise
            time.sleep(1)  # R2 limits writes to the same key to one per second.


class StateObject:
    """Hold the ETag from the last confirmed read or write for compare-and-swap updates."""

    def __init__(self, key, env):
        self.key, self.env = key, env
        self.etag = None

    def read(self):
        data, self.etag = get_object(self.key, self.env)
        if data is not None and not self.etag:
            raise OSError('R2 state read returned no ETag')
        return data

    def write(self, data):
        condition = ('If-Match', self.etag) if self.etag else ('If-None-Match', '*')
        etag = put_object(self.key, data, self.env, condition)
        if not etag:
            raise OSError('R2 state write returned no ETag')
        self.etag = etag


def main(argv=None, env=os.environ):
    op, key, path = argv or sys.argv[1:]
    try:
        if op == 'get':
            data, _ = get_object(key, env)
            if data is not None:
                with open(path, 'wb') as f:
                    f.write(data)
        elif op == 'put':
            with open(path, 'rb') as f:
                put_object(key, f.read(), env)
        else:
            raise SystemExit(f'unknown operation {op}')
    except (OSError, urllib.error.URLError) as exc:
        print(f'r2 {op} failed: {type(exc).__name__}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
