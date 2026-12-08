from backend.dedup import Deduplicator


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_duplicates_inside_the_window_are_dropped():
    clock = FakeClock()
    dedup = Deduplicator(60, clock)
    assert dedup.is_new("5760", "172.30.0.66")
    clock.now = 59
    assert not dedup.is_new("5760", "172.30.0.66")


def test_window_is_not_extended_by_duplicates():
    clock = FakeClock()
    dedup = Deduplicator(60, clock)
    assert dedup.is_new("5760", "172.30.0.66")
    for t in (10, 30, 50):
        clock.now = t
        assert not dedup.is_new("5760", "172.30.0.66")
    clock.now = 61  # 61 s after the first one, even though the last duplicate was at 50
    assert dedup.is_new("5760", "172.30.0.66")


def test_other_rule_or_ip_is_a_new_alert():
    dedup = Deduplicator(60, FakeClock())
    assert dedup.is_new("5760", "172.30.0.66")
    assert dedup.is_new("31164", "172.30.0.66")  # other rule
    assert dedup.is_new("5760", "172.30.0.50")  # other IP
    assert dedup.is_new("5760", None)  # no source IP
