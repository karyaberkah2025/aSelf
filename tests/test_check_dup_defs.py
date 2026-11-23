from __future__ import annotations

from ci.check_dup_defs import find_dups


def test_duplicate_module_functions_are_detected():
    source = "def run():\n    return 1\n\ndef run():\n    return 2\n"
    assert find_dups(source) == [("run", 1, 4)]


def test_duplicate_class_methods_are_detected():
    source = (
        "class Worker:\n"
        "    def stop(self):\n        return 1\n"
        "    def stop(self):\n        return 2\n"
    )
    assert find_dups(source) == [("Worker.stop", 2, 4)]


def test_nested_function_scope_is_checked():
    source = (
        "def outer():\n"
        "    def inner():\n        return 1\n"
        "    def inner():\n        return 2\n"
    )
    assert find_dups(source) == [("outer.<locals>.inner", 2, 4)]


def test_property_setter_pair_is_not_a_duplicate():
    source = (
        "class Worker:\n"
        "    @property\n"
        "    def state(self):\n        return self._state\n"
        "    @state.setter\n"
        "    def state(self, value):\n        self._state = value\n"
    )
    assert find_dups(source) == []


def test_register_decorator_does_not_hide_duplicate():
    source = (
        "def handler():\n    return 1\n"
        "@register\n"
        "def handler():\n    return 2\n"
    )
    assert find_dups(source) == [("handler", 1, 4)]
