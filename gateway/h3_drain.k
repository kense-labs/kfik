namespace kgateway;

// Reload retires only this listener. Process shutdown shares the coordinator's
// deadline, which may still be unpublished on the first signal observation.
nowrap total fn h3_drain_open(active: bool, stopping: bool, deadline_ns: i64, reload_end_ns: i64, now_ns: i64) -> bool
    ensures exact: result == (active && ((stopping && (deadline_ns == 0 || now_ns < deadline_ns)) || (!stopping && now_ns < reload_end_ns)))
{
    return active && ((stopping && (deadline_ns == 0 || now_ns < deadline_ns)) || (!stopping && now_ns < reload_end_ns));
}

// A completed SETTINGS write is not a completed GOAWAY.
nowrap total fn h3_goaway_complete(queued: bool, offset: i64, size: i64) -> bool
    ensures exact: result == (queued && size > 0 && offset == size)
{
    return queued && size > 0 && offset == size;
}
