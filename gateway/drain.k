namespace kgateway;

// SIGTERM can be observed just before the coordinator publishes its deadline.
// A missing deadline never admits new work, but a live relay may finish.
nowrap total fn drain_relay_open(active: bool, deadline_ns: i64, now_ns: i64) -> bool
    ensures exact: result == (active && (deadline_ns == 0 || now_ns < deadline_ns))
{
    return active && (deadline_ns == 0 || now_ns < deadline_ns);
}

// The worker owning the connection must visit it once to send GOAWAY even
// when no more socket readiness notifications will arrive from the client.
nowrap total fn drain_visit_connection(active: bool, expired: bool, notify_h2: bool) -> bool
    ensures exact: result == (!active || expired || notify_h2)
{
    return !active || expired || notify_h2;
}

// Subtract monotonic samples instead of adding the tail to the clock.
nowrap total fn drain_udp_tail_open(start_ns: i64, now_ns: i64) -> bool
    requires start_ns >= 0 && now_ns >= 0
    ensures exact: result == (now_ns >= start_ns && now_ns - start_ns < 500000000)
{
    return now_ns >= start_ns && now_ns - start_ns < 500000000;
}
