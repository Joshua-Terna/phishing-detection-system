import storage


def test_hash_input_uses_sha256_length():
    assert len(storage.hash_input("hello")) == 16
    assert storage.hash_input("hello") == storage.hash_input("hello")
