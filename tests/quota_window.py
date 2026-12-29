"""Keep real-gateway quota assertions within one Unix minute."""
import time


def in_one_minute(probe, *, clock=time.time, sleep=time.sleep):
    """Retry the whole probe once in a fresh window after a clock rollover."""
    for attempt in range(2):
        remaining = 60 - clock() % 60
        # A previous attempt may already have consumed part of this minute.
        if attempt or remaining < 8:
            sleep(remaining + .05)
        minute = int(clock() // 60)
        result = probe()
        if minute == int(clock() // 60):
            return result
    raise TimeoutError("quota test crossed a minute boundary twice")
