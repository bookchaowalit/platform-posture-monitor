"""Opened and resolved findings as security-api audit events (SPEC-001 "Later", live 2026-11-03).

The monitor is platform-identity service client `posture-monitor`: it signs a short client
assertion (RS256, `private_key_jwt`), exchanges it for a 600 s token with audience
`security-api`, and appends one event per change. RS256 is signed with the `openssl` binary so
the package keeps no third-party dependency (R6).
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

from .collect import ProviderError

IDENTITY = 'https://identity-api-production-fad1.up.railway.app'
# Through the edge gateway (platform-api-gateway SPEC-001, first consumer 2026-11-03); rollback = the direct
# URL https://security-api-production-f817.up.railway.app. identity's token endpoint is not behind the gateway.
SECURITY_API = 'https://gateway.bookchaowalit.com/v1/platform-security'
CLIENT_ID = 'posture-monitor'
USER_AGENT = 'posture-monitor/1'
TARGET = re.compile(r'[a-z][a-z0-9_.-]{0,63}')  # security-api identifier rule
SIGN_TIMEOUT = 5
HTTP_TIMEOUT = 30
MAX_EVENTS_PER_RUN = 500
MAX_DRAIN_SECONDS = 120


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def assertion(client_id, token_url, private_key_pem, now=None):
    now = int(now if now is not None else time.time())
    header = _b64(json.dumps({'alg': 'RS256', 'typ': 'JWT'}).encode())
    claims = _b64(json.dumps({'iss': client_id, 'sub': client_id, 'aud': token_url, 'iat': now,
                              'exp': now + 120, 'jti': str(uuid.uuid4())}).encode())
    signing_input = f'{header}.{claims}'
    fd, path = tempfile.mkstemp()
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(private_key_pem)
        sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', path], input=signing_input.encode(),
                             capture_output=True, check=True, timeout=SIGN_TIMEOUT).stdout
    finally:
        os.unlink(path)
    return f'{signing_input}.{_b64(sig)}'


def event_target(finding_id):
    """`<rule>.<subject>` in security-api's identifier alphabet, else `<rule>.h<hash>`."""
    rule, _, subject = finding_id.partition(':')
    readable = f'{rule}.{subject}'.lower().replace('*', 'wildcard')
    if TARGET.fullmatch(readable):
        return readable
    return f'{rule}.h{hashlib.sha256(finding_id.encode()).hexdigest()[:16]}'



def idempotency_key(change, finding_id, generation, epoch=''):
    """Same state generation and finding give the same key, so a retried run never duplicates;
    every written state bumps the generation, so a finding that reopens later is a new event.
    The epoch names one state lineage: a state rebuilt after loss restarts at generation 0 with a
    new epoch, so its keys never collide with the lost lineage's (states before epochs use '')."""
    basis = f'{change}\n{finding_id}\n{generation}' + (f'\n{epoch}' if epoch else '')
    return 'posture-' + hashlib.sha256(basis.encode()).hexdigest()


def _call(req):
    try:
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected -- the Request is built from the IDENTITY / SECURITY_API https module constants, not input
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            return json.load(resp)
    except Exception as exc:  # noqa: BLE001  only the endpoint and error type leave this function
        raise ProviderError(f'{urllib.parse.urlsplit(req.full_url).path}: {type(exc).__name__}') from None


def service_token(private_key_pem):
    form = urllib.parse.urlencode({
        'grant_type': 'client_credentials',
        'client_assertion_type': 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        'client_assertion': assertion(CLIENT_ID, f'{IDENTITY}/v1/token', private_key_pem),
        'audience': 'security-api', 'scope': 'audit:write'}).encode()
    req = urllib.request.Request(f'{IDENTITY}/v1/token', data=form,
                                 headers={'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': USER_AGENT})
    return _call(req)['access_token']


def post_event(body, key, token):
    req = urllib.request.Request(f'{SECURITY_API}/v1/audit', method='POST', data=json.dumps(body).encode(),
                                 headers={'Authorization': f'Bearer {token}', 'Content-Type': 'application/json', 'User-Agent': USER_AGENT,
                                          'Idempotency-Key': key})
    _call(req)


class AuditSink:
    def __init__(self, token, post=post_event, *, clock=time.monotonic, deadline=None):
        self.token, self.post = token, post
        self.clock, self.deadline = clock, deadline

    def __call__(self, events):
        """Post a bounded FIFO batch and return its unsent suffix, including any later batches.

        Each event is {'change', 'id', 'generation'}; the generation is the one it was first seen in,
        so a retried event keeps its idempotency key.
        """
        if not events:
            return []
        deadline = self.clock() + MAX_DRAIN_SECONDS
        if self.deadline is not None:
            deadline = min(deadline, self.deadline)
        if deadline - self.clock() < SIGN_TIMEOUT + HTTP_TIMEOUT:
            return list(events)
        try:
            token = self.token()
        except (ProviderError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, KeyError):
            # identity down, or the assertion could not be signed (bad key, no openssl): retry next run
            return list(events)
        for n, event in enumerate(events[:MAX_EVENTS_PER_RUN]):
            if deadline - self.clock() < HTTP_TIMEOUT:
                return list(events[n:])
            try:
                self.post({'action': f'posture.{event["change"]}', 'target': event_target(event['id'])},
                          idempotency_key(event['change'], event['id'], event['generation'], event.get('epoch', '')), token)
            except ProviderError:
                return list(events[n:])
        return list(events[MAX_EVENTS_PER_RUN:])
