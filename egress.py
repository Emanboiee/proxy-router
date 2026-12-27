"""Pure egress-result classification and transport-recovery policy helpers.

This module is intentionally dependency-free and has no router state.  It is
the first egress seam for issue #66: probe transport/HTTP results can be
classified and tested independently while ``router.py`` keeps its public
compatibility helpers during the staged migration. Primary-first recovery takes
the controller module explicitly instead of importing it, so the seam stays
downward-only.
"""

from __future__ import annotations

import datetime
import json
import re
import time
from email.utils import parsedate_to_datetime


_DNS_ERROR_RE = re.compile(
    r"(getaddrinfo|no such host|nodename nor servname|name or service not known|"
    r"temporary failure in name resolution|could not resolve|servfail)",
    re.IGNORECASE,
)


def transport_reason(error_text: object) -> str:
    """Classify a transport failure as TLS-related or connection-related."""
    text = str(error_text or "").lower()
    if any(token in text for token in (
        "tls", "ssl", "handshake", "certificate", "eof", "alert",
    )):
        return "tls"
    return "connection"


def should_cool_connection(record: dict, fail_threshold: int) -> bool:
    """Require current positive DNS evidence for repeated connection failures."""
    return (not record.get("ok") and record.get("status") is None
            and record.get("dns_ok") is True
            and transport_reason(record.get("error")) != "tls"
            and int(record.get("fails") or 0) >= fail_threshold)


def is_http_policy_outcome(record: dict | None) -> bool:
    """HTTP policy ends warmup; a truncated curl response remains retryable."""
    return (record is not None and record.get("status") is not None
            and not str(record.get("error") or "").startswith("curl("))


def classify_probe_body(status: int, text: str) -> str | None:
    """Return a reputation-block reason for an HTTP response body, if any."""
    if re.search(
        r"error\s*code\s*[:=]?\s*1010|cloudflare.{0,20}1010",
        text,
        re.IGNORECASE,
    ):
        return "cloudflare-1010"
    if (status in (403, 1010)) and "cloudflare" in text.lower():
        return "cloudflare-403"
    return None


def probe_is_model_healthy(result: dict | None, *, is_model: bool = True) -> bool:
    """#219: whether a probe result proves the MODEL path has quota.

    An HTTP 200 at a provider's root URL is not proof that its model endpoint
    can carry requests: the free-model path can return 429 (rate limited) while
    the root still answers 200. A probe whose error is a quota signal is never
    model-healthy, whatever its status. Used by recovery so a generic 200 cannot
    confirm a fallback exit as recovered.
    """
    if not isinstance(result, dict):
        return False
    status = result.get("status")
    if not isinstance(status, int) or not 100 <= status < 600:
        return False
    if is_model:
        if result.get("error") in ("rate-limit-429", "quota-exhausted"):
            return False
        # #258: a 429 is a quota signal regardless of its classified error label;
        # e.g. a 429 body with "error code: 1010" classifies as cloudflare-1010.
        if status == 429:
            return False
    return True


def probe_failure_reason(status: int, text: str) -> tuple[str | None, str | None]:
    """Return ``(error, block_reason)`` for one HTTP probe response."""
    reason = classify_probe_body(status, text)
    if reason is not None:
        return reason, reason
    if status == 429:
        return "rate-limit-429", None
    return None, None


def dns_error_markers(text: str) -> bool:
    """Return whether an error describes failed DNS resolution."""
    return bool(text) and bool(_DNS_ERROR_RE.search(text))


def _int_or_none(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def parse_deadline(value: object) -> int | None:
    """Epoch seconds for an upstream reset, or None when it is unusable."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value) if value > 0 else None
    text = str(value).strip()
    if text.isdigit():
        return int(text) or None
    candidate = text[:-1] + "+00:00" if text[-1:] in ("Z", "z") else text
    try:
        moment = datetime.datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    try:
        return int(moment.timestamp())
    except (OverflowError, OSError, ValueError):
        return None


MAX_QUOTA_DEADLINE_SECONDS = 7 * 86400
DEADLINE_SOURCE_UPSTREAM = "upstream-deadline"
DEADLINE_SOURCE_POLICY = "policy-seconds"


def validated_deadline(deadline, *, now: int) -> tuple[int | None, str]:
    """Return a bounded upstream reset epoch and its evidence source.

    Unusable values cannot extend a selector cooldown; the caller keeps its
    configured policy window instead.
    """
    epoch = parse_deadline(deadline)
    if epoch is None or not int(now) - 60 <= epoch <= int(now) + MAX_QUOTA_DEADLINE_SECONDS:
        return None, DEADLINE_SOURCE_POLICY
    return epoch, DEADLINE_SOURCE_UPSTREAM


def parse_retry_after(value, *, now: float) -> int | None:
    """Read a Retry-After header (RFC 9110 delay-seconds or HTTP-date).

    Unlike ``parse_deadline``, bare digits are a delay measured from ``now``,
    never an epoch. Returns whole epoch seconds when the reset is in the
    future and within ``MAX_QUOTA_DEADLINE_SECONDS``, else None so callers
    keep the configured policy duration.
    """
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        if text.isascii() and text.isdecimal():
            epoch = now + int(text)
        else:
            date = parsedate_to_datetime(text)
            if date.tzinfo is None:
                return None
            epoch = date.timestamp()
    except (ValueError, OverflowError, OSError):
        return None
    resolved, _source = validated_deadline(epoch, now=int(now))
    return resolved


def extended_seconds(seconds: int, deadline, *, now: float) -> int:
    """Policy duration, extended (never shortened) by a valid upstream reset.

    ``deadline`` is epoch seconds; non-positive delays are ignored so a
    header cannot shorten policy.
    """
    resolved, _source = validated_deadline(deadline, now=int(now))
    return max(int(seconds), resolved - int(now)) if resolved is not None else int(seconds)


def response_retry_after(response) -> str | None:
    """The Retry-After response header, or None when absent/unreadable."""
    getter = getattr(getattr(response, "headers", None), "get", None)
    if not callable(getter):
        return None
    value = getter("Retry-After")
    return str(value) if value else None


# Unit separator: curl's write-out tail is ``<status> <time>`` SEP ``<header>``.
CURL_HEADER_SEP = "\x1f"


def curl_header_value(header: str | None) -> str | None:
    """One curl write-out header field, or None when curl could not say.

    ``%header{...}`` only expands from curl 8.3.0; older builds echo the
    placeholder text literally, which must never become a reset deadline.
    """
    value = (header or "").strip()
    if not value or value.startswith("%"):
        return None
    return value


def parse_curl_output(out: str) -> tuple[str, int, float | None, str | None]:
    """Split curl stdout into ``(body, status, latency_ms, retry_after)``."""
    status, latency_ms, retry_after = 0, None, None
    body = out
    if "\n" in out:
        body, tail = out.rsplit("\n", 1)
        meta, _, header = tail.partition(CURL_HEADER_SEP)
        retry_after = curl_header_value(header)
        parts = meta.split()
        if parts and parts[0].isdigit():
            status = int(parts[0])
            if len(parts) > 1:
                try:
                    latency_ms = round(float(parts[1]) * 1000.0, 2)
                except ValueError:
                    latency_ms = None
        else:
            body = out
    return body, status, latency_ms, retry_after


def egress_rank(record: dict, *, now: int, ok_window: int, slow_latency_ms: float,
                fail_threshold: int) -> tuple[int, float]:
    """Rotation preference: lower is better. Recently-OK profiles rank by
    latency (fastest first); known-slow-but-OK and unknown profiles rank
    second; profiles with RECENT repeated failures rank last.

    Failure streaks expire with the ok window: a record whose last probe is
    older than that window carries no signal (it was typically written by
    an era of dishonest probes or long-gone network conditions), so it
    ranks as unknown instead of poisoning the exit forever."""
    if not record:
        return (1, float("inf"))
    ok = record.get("ok")
    last_ok = _int_or_none(record.get("last_ok_at") or record.get("checked_at"))
    checked_at = _int_or_none(record.get("checked_at"))
    fails = _int_or_none(record.get("fails") or 0) or 0
    window = int(ok_window)
    fresh = checked_at is not None and now - checked_at < window
    if ok and last_ok is not None and now - last_ok < window:
        latency = float(record.get("latency_ms") or float("inf"))
        if latency < float(slow_latency_ms):
            return (0, latency)
        return (2, latency)
    if fails >= int(fail_threshold) and fresh:
        return (3, float("inf"))
    return (1, float("inf"))


def lru_key(record: dict) -> int:
    """Autoroute key: epoch of the exit's last verified OK probe (older =
    preferred; 0 = never used = preferred first)."""
    try:
        return int(record.get("last_ok_at") or record.get("checked_at") or 0)
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------------------
# primary-first transport recovery
# ---------------------------------------------------------------------------

RECOVERY_PRIMARY_ATTEMPTS = 3
RECOVERY_PRIMARY_BUDGET_SECONDS = 30.0

# Reasons that mark a fallback as owned by automatic transport recovery. A
# supervisor may clear these; an operator-selected fallback (default reason
# "transport") must stay selected until the operator says otherwise.
AUTOMATIC_FALLBACK_REASONS = frozenset({
    "429", "confirmed-stall", "timeout", "tls", "connection",
    "restore-pending", "primary-unhealthy",
})

# #225: shared egress-record field names for SOCKS CONNECT evidence. Kept here
# (the egress leaf) as the single source of truth so writers and readers cannot
# drift apart; provider_lifecycle imports these instead of hardcoding literals.
SOCKS_CONNECT_OK = "socks_connect_ok"
SOCKS_CONNECT_CODE = "socks_connect_code"


def quota_active(record: dict | None, now: int) -> bool:
    """True while one egress record carries an unexpired quota marker.

    Deadline-derived, never latched: an expired marker reads eligible again
    without anything having to clear it. A marker with no usable deadline stays
    active until cleared, so one malformed record cannot hand a quota-blocked
    exit back to the selector.
    """
    if not isinstance(record, dict) or not record.get("exhausted"):
        return False
    for key in ("quota_until", "exhausted_until"):
        raw = record.get(key)
        if raw is None:
            continue
        try:
            deadline = datetime.datetime.fromisoformat(str(raw)).timestamp()
        except (TypeError, ValueError, OverflowError):
            return True
        return int(now) < deadline
    return True


def quota_unknown(record: dict | None, now: int, ok_window: int) -> bool:
    """True when an egress record is too old to certify quota health (#219).

    A clean-but-ancient ``ok=true, exhausted=false`` record is exactly the
    state that parked a model lane on a dead fallback: the router trusted a
    check from weeks ago. Outside ``ok_window`` the answer is unknown, not
    healthy. An empty record (never probed) is unknown too.
    """
    if not isinstance(record, dict) or not record:
        return True
    checked = _int_or_none(record.get("checked_at") or record.get("last_ok_at"))
    if checked is None:
        return True
    return int(now) - checked >= int(ok_window)


def exit_unusable(record: dict | None, now: int, ok_window: int) -> bool:
    """True when an exit is quota-exhausted OR its health is stale (#219).

    No record at all stays eligible (fail-open): that is absence of evidence,
    not bad evidence. Once a record exists, a clean-but-ancient one is unsafe
    to trust for a model-path fallback.
    """
    if not isinstance(record, dict) or not record:
        return False
    return quota_active(record, now) or quota_unknown(record, now, ok_window)


def fresh_failure(record: dict | None, now: int, ok_window: int) -> bool:
    """True when a record holds a recent failed probe (#225).

    ``exit_unusable`` covers quota and staleness for the #219 fallback gate,
    but a record with ``ok=false`` and a fresh timestamp still reads usable
    there. Status must not repeat that mistake: a fresh failed probe is direct
    evidence the exit cannot serve traffic, so the affected lane is degraded
    until a fresh success clears it. An old failure ages out with ``ok_window``
    and is then covered by ``quota_unknown`` instead.
    """
    if not isinstance(record, dict) or not record:
        return False
    # A fresh successful HTTP probe rode the tunnel, so it is authoritative
    # evidence the exit carries traffic now. Clear any lingering CONNECT flag
    # from an older rejection (#225 deploy review): without this, a recovered
    # lane stays degraded forever because record_egress(ok=True) never touched
    # socks_connect_ok. The connect flag only matters when ok is not True.
    # #216: a fresh model-path stall (response-header timeout) is degraded
    # evidence even though the generic probe returned ok=true/200. Only the
    # timeout class counts; quota 429 stays on its own axis.
    if record.get("ok") is True:
        stall = _int_or_none(record.get("upstream_error_at"))
        if stall is not None and int(now) - stall < int(ok_window) \
                and record.get("upstream_error") == "timeout":
            return True
        return False
    if record.get("ok") is not False and record.get(SOCKS_CONNECT_OK) is not False:
        return False
    checked = _int_or_none(record.get("checked_at") or record.get("last_ok_at"))
    if checked is None:
        return True
    return int(now) - checked < int(ok_window)


def config_generation(path) -> list | None:
    """#225: identity (inode, mtime_ns, size) of a config artifact. A health
    record stamped with an older generation cannot certify the current network."""
    try:
        st = path.stat()
        return [st.st_ino, st.st_mtime_ns, st.st_size]
    except (OSError, AttributeError):
        return None


# #225: after a failed probe the lane is degraded; one passing probe is only a
# candidate recovery, not proof. Rapid flap/recovery cycles (SOCKS reject -> ok
# -> reject) would otherwise toggle the status green on every other probe, so a
# recovering lane needs this many consecutive passing probes before it reads
# healthy again. Failure stays immediate: degrading never waits for a streak.
RECOVERY_CONFIRMATIONS = 2


def recovery_pending(record: dict | None) -> bool:
    """#225: True while a previously failed exit has not yet confirmed recovery.

    Records without the ``recovering`` marker (legacy or hand-written) are
    never pending, so the existing evidence contract is unchanged for them.
    """
    return isinstance(record, dict) and record.get("recovering") is True


def recovery_streak(record: dict | None) -> int:
    """Consecutive passing probes recorded on a lane (#225 hysteresis)."""
    if not isinstance(record, dict):
        return 0
    return _int_or_none(record.get("ok_streak")) or 0


def usable_evidence(record: dict | None, now: int, ok_window: int,
                    generation: list | None = None) -> bool:
    """True only when a record is neither quota-dead/stale nor freshly failed.

    This is the status-side health verdict (#225): missing or unparseable
    evidence is not usable, stale evidence is not usable, a fresh failed probe
    is not usable, and a lane still confirming recovery after a failure is not
    usable yet (flap hysteresis). Kept separate from ``exit_unusable`` so the
    #219 fallback gate keeps its documented fail-open-on-absence contract.
    """
    if not isinstance(record, dict) or not record:
        return False
    # #225: a record stamped with a previous config generation is not current
    # evidence. Legacy records with no generation remain usable (no invalidation).
    stamped = record.get("generation")
    if generation is not None and "generation" in record:
        # A stamped (but None/malformed) generation cannot prove it is current;
        # a record with no generation key at all is legacy and stays usable.
        if not isinstance(stamped, (list, tuple)) or list(stamped) != list(generation):
            return False
    return (not exit_unusable(record, now, ok_window)
            and not fresh_failure(record, now, ok_window)
            and not recovery_pending(record))


def degraded_detail(record: dict | None, now: int, ok_window: int,
                    generation: list | None = None) -> str:
    """One-line reason a proxy-backed lane is degraded (#225).

    Priority matters: an active quota block is more specific than a generic
    failed probe, and a rejected CONNECT more specific than an old success.
    """
    if not isinstance(record, dict) or not record:
        return "egress health stale or unknown"
    if quota_active(record, now):
        return "quota exhausted"
    if generation is not None and "generation" in record:
        stamped = record.get("generation")
        if not isinstance(stamped, (list, tuple)) or list(stamped) != list(generation):
            return "egress health from previous config generation"
    # #225: a lane recovering from a failure reports its confirmation progress
    # instead of claiming either healthy or a fresh failure.
    if record.get("ok") is True and recovery_pending(record):
        return f"recovering ({recovery_streak(record)}/{RECOVERY_CONFIRMATIONS} ok probes)"
    # A FRESH ok=true probe rode the tunnel and is authoritative: mirror the
    # fresh_failure override so a recovered exit cannot misreport an old CONNECT
    # rejection as its cause (#225 correctness council). A STALE ok=true record
    # is still stale evidence and must keep the "stale" reason.
    if record.get("ok") is True:
        stall = _int_or_none(record.get("upstream_error_at"))
        if stall is not None and int(now) - stall < int(ok_window) \
                and record.get("upstream_error") == "timeout":
            return "model path stalled (response headers timeout)"
        checked = _int_or_none(record.get("checked_at") or record.get("last_ok_at"))
        if checked is not None and int(now) - checked < int(ok_window):
            return "egress probe failed"
    if record.get(SOCKS_CONNECT_OK) is False:
        code = record.get(SOCKS_CONNECT_CODE)
        return f"socks connect rejected (rep={code})" if code is not None else "socks connect rejected"
    if fresh_failure(record, now, ok_window):
        return "egress probe failed"
    return "egress health stale or unknown"


def restorable_fallback(router, name: str, *, automatic: bool) -> str | None:
    """Return the serving fallback when a restore may proceed, else ``None``.

    A ``confirmed-stall`` park may sit on another configured provider, not only
    on ``direct``. That is router-owned transport recovery, so it is restorable;
    an operator-selected provider fallback (default reason ``transport``) is
    not, and a supervisor-driven call never clears one.
    """
    serving = router.active_fallback(name)
    if serving is None:
        return None
    try:
        loaded = json.loads(router._fallback_state_path(name).read_text())
    except (OSError, ValueError, TypeError):
        loaded = {}
    marker = loaded if isinstance(loaded, dict) else {}
    if automatic and marker.get("reason") not in AUTOMATIC_FALLBACK_REASONS:
        return None
    # #219: all automatic transport reasons (429/timeout/tls/connection) are
    # restorable; line 300 already restricts to the automatic set, so the
    # force fast-path is not inert for response_event-parked fallbacks.
    if serving != "direct" and marker.get("reason") not in AUTOMATIC_FALLBACK_REASONS:
        return None
    return serving


def recover_primary_route(router, name: str, reachable) -> int:
    """Try distinct eligible primary exits; retain the original on exhaustion.

    The budget limits starting new attempts, not engine reload duration.
    Return 2 if rollback fails, so callers cannot continue from uncertain state.
    """
    if router.active_fallback(name) or router.is_proxy_provider(name):
        return 1
    original = router.persisted_active(name) or router.resolve_active(name)
    if original is None:
        return 1
    attempted = {original}
    deadline = time.monotonic() + RECOVERY_PRIMARY_BUDGET_SECONDS
    for _ in range(RECOVERY_PRIMARY_ATTEMPTS):
        if router.MANUAL_OFF_FILE.exists() or not router._automatic_proxy_mode():
            return 3
        if time.monotonic() >= deadline:
            break
        available = [p for p in router.provider_files(name)
                     if p not in attempted and router._profile_error(p) is None
                     and not router.is_cooled_down(name, p)
                     and not router.egress_is_blocked(name, p)
                     and not router.egress_is_exhausted(name, p)]
        if not available:
            break
        if router.rotation_policy() == "least-recent":
            available = [p for p in available
                         if router._egress_rank(router.read_egress(name, p))[0] < 3] or available
            chosen = min(available, key=lambda p: (
                router._lru_key(router.read_egress(name, p)), p.stem))
        else:
            chosen = min(available,
                         key=lambda p: router._egress_rank(router.read_egress(name, p)))
        attempted.add(chosen)
        # Probe the stalled destination through this exit instead of spending a
        # full generic readiness window on every candidate.
        rc = router.rotate(name, to=chosen.stem, reason="timeout",
                           probe=False, automatic=True)
        if rc == 3 or router.MANUAL_OFF_FILE.exists() or not router._automatic_proxy_mode():
            return 3
        if rc == 0:
            if reachable():
                print(f"route recovered: {name} -> {chosen.stem}")
                return 0
            router._apply_upstream_failure(
                name, chosen, "timeout",
                int(router._providers.get(name, {}).get("cooldown_seconds", 60)))
    current = router.persisted_active(name) or router.resolve_active(name)
    if current != original:
        if router.MANUAL_OFF_FILE.exists() or not router._automatic_proxy_mode():
            return 3
        if router.engine_reload({name: original}) != 0:
            return 2
        router.set_active(name, original)
        router.record_rotation(name, original)
    return 1
