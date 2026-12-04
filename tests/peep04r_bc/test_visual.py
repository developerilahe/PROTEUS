from PIL import Image

from experiments.peep04r_bc.visual import blocked, evaluate_visual, hamming, phash


def test_visual_is_explicitly_unavailable_without_screenshots():
    result = evaluate_visual([], [])
    assert result["status"] == "NOT_COMPUTABLE"
    assert result["eligible_images"] == 0
    assert "encrypted" in result["reason"]
    assert blocked("x")["methods"]["CLIP"]["status"] == "NOT_COMPUTABLE"


def test_phash_is_deterministic_and_bounded(tmp_path):
    path = tmp_path / "image.png"
    image = Image.new("RGB", (64, 64), "white")
    for x in range(20, 44):
        for y in range(20, 44):
            image.putpixel((x, y), (0, 0, 0))
    image.save(path)
    first = phash(path)
    second = phash(path)
    assert first == second
    assert hamming(first, second) == 0
