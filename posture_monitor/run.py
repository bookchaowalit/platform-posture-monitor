"""One monitor run: collect, evaluate, diff, alert, then write state (SPEC-001 R3, R4)."""
import argparse
import json
import os
import sys
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from . import sentry
from .audit import AuditSink, service_token
from .checks import PROBE_RULES, Finding, evaluate, inconclusive_crawler_checks
from .collect import Cloudflare, ProviderError, dangling_cnames, probe_all, web_hosts
from .r2 import StateObject
from .report import diff, dump_state, load_epoch, load_meta, load_state, message, public_summary

OK, PROVIDER_FAILED, NOTIFY_FAILED = 0, 2, 3
# Stop launching audit requests by minute six of the CLI, before notifications and the final R2 PUT.
AUDIT_CLI_DEADLINE_SECONDS = 360


def live_findings(env):
    cf = Cloudflare(env['CLOUDFLARE_API_TOKEN'], env['CLOUDFLARE_ACCOUNT_ID'],
                    env.get('POSTURE_ZONE', 'bookchaowalit.com'))
    records, access, zone, workers_dev = cf.inventory()
    now = datetime.now(UTC)
    r2 = cf.r2_usage(now)
    probes = probe_all(web_hosts(records))
    found = evaluate(records, access, zone, workers_dev, probes, now, dangling_cnames(records), r2=r2)
    unknown = {host for host, p in probes.items() if not p.reachable}
    return found, unknown, inconclusive_crawler_checks(probes)


def carry_forward(previous, current, unknown, unknown_checks=frozenset()):
    """Keep probe findings with no verdict this run (host unreachable, or that one crawler probe
    failed), so an outage never resolves them."""
    have = {f.id for f in current}
    kept = [Finding(f['rule'], f['severity'], f['subject']) for f in previous.values()
            if f['rule'] in PROBE_RULES and f['id'] not in have
            and (f['subject'] in unknown or (f['rule'], f['subject']) in unknown_checks)]
    return current + kept


def telegram(env):
    def send(text):
        data = json.dumps({'chat_id': env['TELEGRAM_CHAT_ID'], 'text': text,
                           'disable_web_page_preview': True}).encode()
        req = urllib.request.Request(f'https://api.telegram.org/bot{env["TELEGRAM_BOT_TOKEN"]}/sendMessage',
                                     data=data, headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=20) as resp:
            if not json.load(resp).get('ok'):
                raise OSError('telegram refused the message')
    return send


def _local_state(path):
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _state_failure(out):
    print(json.dumps({'status': 'state_failed'}), file=out)
    return PROVIDER_FAILED


def run(state_in, state_out, findings_fn, send, out=sys.stdout, audit=None, state_store=None):
    """Returns the exit code.

    An unreadable input state or a failed inventory leaves the previous state in place. When
    configured, the checkpoint saves new audit events with the associated findings before sending
    anything. The output state keeps the remaining queues. Non-zero exits drive the heartbeat.
    """
    try:
        previous_bytes = _local_state(state_in) if state_store is None else state_store.read()
        previous_text = '' if previous_bytes is None else previous_bytes.decode('utf-8')
        if previous_bytes is not None and not previous_text.strip():
            raise ValueError('existing state is empty')
        previous = load_state(previous_text)
        generation, pending_messages, pending_audit = load_meta(previous_text)
        epoch = load_epoch(previous_text)
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return _state_failure(out)

    try:
        current, unknown, *rest = findings_fn()
        unknown_checks = rest[0] if rest else frozenset()
    except ProviderError as exc:
        # Public log: the failing endpoint path and error type only, never a hostname.
        print(json.dumps({'status': 'provider_failed', 'error': str(exc)}), file=out)
        return PROVIDER_FAILED
    current = carry_forward(previous or {}, current, unknown, unknown_checks)
    opened, resolved = diff(previous or {}, current)

    new = [('opened', f.id) for f in opened] + [('resolved', f['id']) for f in resolved]
    events = pending_audit + [{'change': c, 'id': i, 'generation': generation, **({'epoch': epoch} if epoch else {})}
                              for c, i in new]
    queue = list(pending_messages)
    text = message(opened, resolved, current, first_run=previous is None)
    if text:
        queue.append(text)
    checkpoint = None
    if new and state_store is not None:
        checkpoint = dump_state(current, generation + 1, pending_messages=queue, pending_audit=events,
                                epoch=epoch).encode('utf-8')
        try:
            state_store.write(checkpoint)
        except (OSError, KeyError):
            return _state_failure(out)

    pending_events = audit(events) if audit else events
    unsent = []
    for n, item in enumerate(queue):
        try:
            send(item)
        except Exception:  # noqa: BLE001  kept in state, retried next run
            unsent = queue[n:]
            break

    final_state = dump_state(current, generation + 1, pending_messages=unsent, pending_audit=pending_events,
                             epoch=epoch).encode('utf-8')
    try:
        if state_store is not None and final_state != checkpoint:
            state_store.write(final_state)
        if state_out is not None:
            state_out.write_bytes(final_state)
    except (OSError, KeyError):
        return _state_failure(out)
    summary = json.loads(public_summary(current, len(opened), len(resolved)))
    audit_pending = bool(audit and pending_events)
    if pending_events:
        summary['audit_pending'] = len(pending_events)
    if audit_pending:
        summary['status'] = 'audit_failed'
    if unsent:
        summary['status'], summary['alerts_pending'] = summary.get('status', 'notify_failed'), len(unsent)
    print(json.dumps(summary), file=out)
    return PROVIDER_FAILED if audit_pending else NOTIFY_FAILED if unsent else OK


def main(argv=None):
    deadline = time.monotonic() + AUDIT_CLI_DEADLINE_SECONDS
    p = argparse.ArgumentParser(prog='posture_monitor')
    p.add_argument('--state-in', type=Path)
    p.add_argument('--state-out', type=Path)
    p.add_argument('--no-notify', action='store_true', help='print the alert to stderr instead of Telegram')
    p.add_argument('--require-audit', action='store_true',
                   help='fail (exit 2) when POSTURE_IDENTITY_PRIVATE_KEY_PEM is missing instead of skipping the audit')
    p.add_argument('--r2-state-key', help='read and conditionally write this R2 state object')
    args = p.parse_args(argv)
    if args.r2_state_key is None and (args.state_in is None or args.state_out is None):
        p.error('provide --r2-state-key or both --state-in and --state-out')
    if args.r2_state_key is not None and args.state_in is not None:
        p.error('--state-in and --r2-state-key select different state inputs')
    env = os.environ
    send = (lambda text: print(text, file=sys.stderr)) if args.no_notify else telegram(env)
    key = env.get('POSTURE_IDENTITY_PRIVATE_KEY_PEM')
    if args.require_audit and not key:
        print(json.dumps({'status': 'audit_failed', 'error': 'missing POSTURE_IDENTITY_PRIVATE_KEY_PEM'}))
        return PROVIDER_FAILED
    audit = AuditSink(lambda: service_token(key), deadline=deadline) if key else None
    state_store = StateObject(args.r2_state_key, env) if args.r2_state_key is not None else None
    return run(args.state_in, args.state_out, lambda: live_findings(env), send, audit=audit, state_store=state_store)


def cli(argv=None, env=None, reporter_factory=sentry.from_env):
    """`python -m posture_monitor`: main() plus optional Sentry for an exception that ends the run (ADR-0006).

    Off unless SENTRY_DSN is set. Handled failures keep their exit codes and the heartbeat; only an
    exception that escapes main() is sent, then re-raised so the run still fails as before.
    """
    reporter = reporter_factory('platform-posture-monitor', os.environ if env is None else env)
    try:
        return main(argv)
    except Exception as exc:
        if reporter is not None:
            reporter.capture_exception(exc, tags={'job': 'posture-monitor'})
        raise
