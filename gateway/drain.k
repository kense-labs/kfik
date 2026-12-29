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

// Bound UDP tail draining by both the process-wide shutdown deadline and a
// fixed local budget. The local cap prevents an idle UDP session from keeping
// shutdown open forever when the configured process deadline is very large.
let UDP_DRAIN_BUDGET_NS: i64 = 2000000000;

nowrap total fn drain_udp_tail_open(start_ns: i64, deadline_ns: i64, now_ns: i64, budget_ns: i64) -> bool
    requires true
    ensures exact: result == (start_ns >= 0 && now_ns >= 0 && now_ns >= start_ns && budget_ns > 0 &&
        (deadline_ns == 0 || (deadline_ns > 0 && now_ns < deadline_ns)) &&
        now_ns - start_ns < budget_ns)
{
    if start_ns < 0 || now_ns < 0 || now_ns < start_ns || budget_ns <= 0 { return false; }
    let elapsed = now_ns - start_ns;
    return (deadline_ns == 0 || (deadline_ns > 0 && now_ns < deadline_ns)) && elapsed < budget_ns;
}
