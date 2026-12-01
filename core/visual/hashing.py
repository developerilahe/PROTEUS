"""Pillow-only perceptual hashing helpers (no numpy, no network, no native libs).

A hash is ``bytes`` with one byte per bit (0 or 1), length ``hash_size ** 2``.
This keeps Hamming comparisons obvious and avoids bit-packing mistakes.
Reference assets store hashes as ``<algorithm>-<version>:<hex of bit bytes>``.
"""
from __future__ import annotations

import math
import statistics
from PIL import Image

HASH_VERSION = "1"


def _check_size(hash_size: int) -> None:
    if isinstance(hash_size, bool) or not isinstance(hash_size, int) or hash_size < 2:
        raise ValueError("hash_size must be an integer >= 2")


def _gray(image: Image.Image, size: tuple[int, int]) -> Image.Image:
    if not isinstance(image, Image.Image):
        raise TypeError("image must be a PIL Image")
    return image.convert("L").resize(size, Image.Resampling.LANCZOS)


def _bits(values: list[bool]) -> bytes:
    return bytes(1 if value else 0 for value in values)


def _pixels(image: Image.Image) -> list[int]:
    """Flattened pixels; prefer the non-deprecated Pillow API when available."""
    getter = getattr(image, "get_flattened_data", None)
    return list(getter()) if callable(getter) else list(image.getdata())


def dhash(pixels: Image.Image, hash_size: int = 16) -> bytes:
    """Difference hash: for each horizontal pair in a (n+1) x n grayscale
    thumbnail, set a bit when the left pixel is brighter than the right one.

    Resizing removes resolution differences; the comparison removes most
    uniform brightness changes.
    """
    _check_size(hash_size)
    thumb = _gray(pixels, (hash_size + 1, hash_size))
    data = _pixels(thumb)
    width = hash_size + 1
    return _bits([
        data[row * width + col] > data[row * width + col + 1]
        for row in range(hash_size)
        for col in range(hash_size)
    ])


def ahash(pixels: Image.Image, hash_size: int = 16) -> bytes:
    """Average hash: bit is 1 when the thumbnail pixel exceeds its mean."""
    _check_size(hash_size)
    thumb = _gray(pixels, (hash_size, hash_size))
    data = _pixels(thumb)
    mean = sum(data) / len(data)
    return _bits([value > mean for value in data])


def _dct_coefficients(pixels: list[int], n: int, hash_size: int) -> list[float]:
    """Separable 2D DCT computed with pure Python and precomputed cosines."""
    basis = [
        [math.cos(math.pi * (2 * x + 1) * u / (2 * n)) for u in range(n)]
        for x in range(n)
    ]
    alpha = [math.sqrt(1 / n) if u == 0 else math.sqrt(2 / n) for u in range(n)]
    rows: list[list[float]] = []
    for y in range(n):
        row = [sum(basis[x][u] * pixels[y * n + x] for x in range(n)) for u in range(n)]
        rows.append(row)
    coefficients: list[float] = []
    for u in range(hash_size):
        for v in range(hash_size):
            value = sum(basis[y][v] * rows[y][u] for y in range(n))
            coefficients.append(value * alpha[u] * alpha[v])
    return coefficients


def phash(pixels: Image.Image, hash_size: int = 16) -> bytes:
    """Perceptual hash from the low-frequency DCT coefficients.

    The image is resized to ``4 * hash_size`` square, converted to grayscale,
    transformed with a separable DCT, and compared against the median of the
    low-frequency coefficients (DC excluded). A bit is 1 when the coefficient
    exceeds that median.
    """
    _check_size(hash_size)
    n = hash_size * 4
    thumb = _gray(pixels, (n, n))
    coefficients = _dct_coefficients(_pixels(thumb), n, hash_size)
    median = statistics.median(coefficients)
    return _bits([value > median for value in coefficients])


def hamming(a: bytes | tuple[int, ...] | list[int], b: bytes | tuple[int, ...] | list[int]) -> int:
    """Count differing bit positions; trailing unmatched bits all differ."""
    left, right = tuple(a), tuple(b)
    differing = sum(1 for x, y in zip(left, right) if x != y)
    return differing + abs(len(left) - len(right))


def normalized_similarity(
    a: bytes | tuple[int, ...] | list[int],
    b: bytes | tuple[int, ...] | list[int],
) -> float:
    """Return ``max(0, 1 - hamming(a, b) / max(len(a), len(b)))`` in [0, 1].

    ``N`` is the larger bit count, so unequal-length hashes cannot score above
    the fraction of positions that actually agree. Two empty hashes are treated
    as identical (1.0); one empty and one non-empty hash score 0.0. Similarity
    is a comparison of supplied hashes only: it never infers input quality.
    """
    left, right = tuple(a), tuple(b)
    length = max(len(left), len(right))
    if length == 0:
        return 1.0
    return max(0.0, min(1.0, 1.0 - hamming(left, right) / length))


def format_hash(bits: bytes, algorithm: str, version: str = HASH_VERSION) -> str:
    """Encode bit bytes as the reference asset string format."""
    if any(bit not in (0, 1) for bit in bits):
        raise ValueError("hash bits must be 0 or 1")
    return f"{algorithm}-{version}:{bits.hex()}"


def parse_hash(text: str, algorithm: str, version: str = HASH_VERSION) -> bytes | None:
    """Decode a reference asset string; return None for a non-matching format."""
    if not isinstance(text, str):
        return None
    prefix = f"{algorithm}-{version}:"
    if not text.startswith(prefix):
        return None
    try:
        bits = bytes.fromhex(text[len(prefix):])
    except ValueError:
        return None
    if not bits or any(bit not in (0, 1) for bit in bits):
        return None
    return bits
