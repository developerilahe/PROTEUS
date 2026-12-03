from experiments.detection.partitions import partition


def test_domain_and_content_links_are_transitive():
    rows = [
        {"url": "https://a.example.com", "text": "repeated content " * 30},
        {"url": "https://b.example.com", "text": "different content " * 30},
        {"url": "https://other.test", "text": "repeated content " * 30},
    ]
    result = partition(rows)
    assert len({r["group"] for r in result}) == 1
    assert len({r["partition"] for r in result}) == 1


def test_partition_is_reproducible_and_label_independent():
    rows = [{"url": f"https://example{i}.test", "text": "", "label": i % 2}
            for i in range(40)]
    first = partition(rows)
    assert first == partition([dict(r, label=1-r["label"]) for r in rows])
    assert set(r["partition"] for r in first) <= {"training", "validation", "calibration"}


def test_near_identical_content_cannot_cross_partitions():
    text = " ".join(f"token{i}" for i in range(200))
    rows = [{"url": "https://a.test", "text": text},
            {"url": "https://b.test", "text": text + " footer"}]
    assert partition(rows)[0]["group"] == partition(rows)[1]["group"]
