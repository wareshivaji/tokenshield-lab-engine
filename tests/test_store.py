"""The exchange store's two behaviours that are easy to get subtly wrong.

Both are load-bearing and neither is exercised by the migrated endpoints yet -
the store is empty until Phase 4 - so they are tested directly rather than
waiting for a symptom.
"""
from engine.store import ExchangeStore


def ex(n):
    return {"id": "e%d" % n, "n": n}


def test_list_returns_newest_first():
    s = ExchangeStore()
    for i in range(5):
        s.add(ex(i))
    assert [e["n"] for e in s.list()] == [4, 3, 2, 1, 0]


def test_limit_counts_from_the_newest_end():
    """The subtle one. Taking the FIRST `limit` and reversing them would page
    through the oldest history while claiming to show recent activity - and it
    would look right for any run shorter than the limit."""
    s = ExchangeStore()
    for i in range(10):
        s.add(ex(i))
    assert [e["n"] for e in s.list(3)] == [9, 8, 7]


def test_capacity_evicts_the_oldest():
    s = ExchangeStore(capacity=3)
    for i in range(5):
        s.add(ex(i))
    assert s.size == 3
    assert [e["n"] for e in s.list()] == [4, 3, 2]


def test_a_nonsense_capacity_does_not_silently_discard_everything():
    """A zero capacity would make every append a no-op, and the endpoint would
    report an empty history that reads as "nothing has run yet" rather than as
    a misconfiguration."""
    s = ExchangeStore(capacity=0)
    s.add(ex(1))
    assert s.size == 1
    assert s.capacity == 200


def test_get_finds_by_id_and_returns_none_otherwise():
    s = ExchangeStore()
    s.add(ex(7))
    assert s.get("e7")["n"] == 7
    assert s.get("nope") is None


def test_clear_empties_it():
    s = ExchangeStore()
    for i in range(3):
        s.add(ex(i))
    s.clear()
    assert s.size == 0
    assert s.list() == []


def test_limit_larger_than_the_buffer_is_harmless():
    s = ExchangeStore()
    s.add(ex(1))
    assert len(s.list(500)) == 1
