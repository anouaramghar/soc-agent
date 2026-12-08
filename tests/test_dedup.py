from backend.dedup import Deduplicator


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def let_through(dedup: Deduplicator, rule_id: str, srcip: str | None) -> bool:
    """What the API does: check, then remember only what it lets through."""
    if dedup.is_duplicate(rule_id, srcip):
        return False
    dedup.remember(rule_id, srcip)
    return True


def test_duplicates_inside_the_window_are_dropped():
    clock = FakeClock()
    dedup = Deduplicator(60, clock)
    assert let_through(dedup, "5760", "172.30.0.66")
    clock.now = 59
    assert not let_through(dedup, "5760", "172.30.0.66")


def test_window_is_not_extended_by_duplicates():
    clock = FakeClock()
    dedup = Deduplicator(60, clock)
    assert let_through(dedup, "5760", "172.30.0.66")
    for t in (10, 30, 50):
        clock.now = t
        assert not let_through(dedup, "5760", "172.30.0.66")
    clock.now = 61  # 61 s after the first one, even though the last duplicate was at 50
    assert let_through(dedup, "5760", "172.30.0.66")


def test_other_rule_or_ip_is_a_new_alert():
    dedup = Deduplicator(60, FakeClock())
    assert let_through(dedup, "5760", "172.30.0.66")
    assert let_through(dedup, "31164", "172.30.0.66")  # other rule
    assert let_through(dedup, "5760", "172.30.0.50")  # other IP
    assert let_through(dedup, "5760", None)  # no source IP


def test_checking_alone_does_not_start_a_window():
    dedup = Deduplicator(60, FakeClock())
    assert not dedup.is_duplicate("5760", "172.30.0.66")
    assert not dedup.is_duplicate("5760", "172.30.0.66")  # never remembered


def test_expired_keys_are_forgotten():
    clock = FakeClock()
    dedup = Deduplicator(60, clock)
    dedup.remember("5760", "172.30.0.66")
    clock.now = 120
    dedup.remember("31164", "172.30.0.66")
    assert list(dedup._passed_at) == [("31164", "172.30.0.66")]
