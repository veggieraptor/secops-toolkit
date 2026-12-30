import pytest

from ssh_brute_force_detector import ...


def test_positive_int_should_return_value():
    assert positive_int("2") == 2


if __name__ == "__main__":
    test_positive_int_should_return_value()
