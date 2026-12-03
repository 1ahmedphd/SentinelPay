import io, json, random, contextlib
from faker import Faker
from agents.data_sanitizer import DataSanitizer
from data.generate_synthetic_data import generate_transactions

s = DataSanitizer(mode="regex")


def run(text):
    with contextlib.redirect_stdout(io.StringIO()):
        return s.sanitize_transaction(text)


def test_formats_are_masked():
    assert run("4111-1111-1111-1111") == "411111******1111"
    assert run("4111 1111 1111 1111") == "411111******1111"
    assert run("card 5555555555554444 ok") == "card 555555******4444 ok"


def test_non_card_numbers_untouched():
    for text in ["id 123e4567-e89b-12d3-a456-426614174000", "amt 150.00 on 2026-03-01"]:
        assert run(text) == text


def test_no_leaks_or_false_positives_on_synthetic_data():
    random.seed(1)
    Faker.seed(1)
    for tx in generate_transactions(2000):
        assert tx["pan"] not in run(json.dumps(tx))
        without_pan = {k: v for k, v in tx.items() if k != "pan"}
        raw = json.dumps(without_pan)
        assert run(raw) == raw
