"""
    Confirmation helpers shared by the active checks.

    These are deliberately pure (no I/O): the caller does the requests and the
    timing, then hands the numbers here so the maths stays testable and the same
    rule can back command-injection timing, blind SQLi timing and anything else
    that proves itself by making the server wait.
"""


def time_scales_linearly(base_ms, d1_ms, delay1_s, d2_ms, delay2_s,
                         floor_ratio=0.6, scale_low=1.6):
    """
        Decide whether a pair of delayed responses prove a real, controllable
        server-side sleep rather than a slow page or a one-off network blip.

        base_ms  : network time of a benign (no-delay) request.
        d1_ms    : network time when asking the server to sleep delay1_s.
        d2_ms    : network time when asking it to sleep delay2_s (usually 2x).

        A genuine injection must (a) actually add roughly the delay we asked for
        on each probe, and (b) scale: doubling the requested sleep must roughly
        double the extra time. Both guard against false positives from a target
        that is simply slow.
    """
    delta1 = d1_ms - base_ms
    delta2 = d2_ms - base_ms

    # Each probe must add at least `floor_ratio` of the sleep it requested.
    if delta1 < floor_ratio * delay1_s * 1000.0:
        return False
    if delta2 < floor_ratio * delay2_s * 1000.0:
        return False

    # The longer sleep must add proportionally more time (linear scaling).
    if delta1 <= 0:
        return False
    if delta2 < scale_low * delta1:
        return False
    return True


def stable_difference(true_len, false_len, min_delta=1):
    """
        A boolean-based signal: the TRUE and FALSE responses must differ by at
        least `min_delta` bytes to count as a real content difference.
    """
    return abs(true_len - false_len) >= min_delta
