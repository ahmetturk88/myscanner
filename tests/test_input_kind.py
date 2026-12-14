"""#92: every tool's box knows its own kind of input; the website and the app use the same cases."""
import json
from pathlib import Path

import pytest

from services.input_kind import classify, mismatch

CASES = json.loads((Path(__file__).parent / 'input_kind_cases.json').read_text())


@pytest.mark.parametrize('value,kind', CASES['classify'])
def test_classify(value, kind):
    assert classify(value) == kind


@pytest.mark.parametrize('case', CASES['mismatch'])
def test_mismatch(case):
    tool, value, home = case[:3]
    invalid = len(case) > 3
    found = mismatch(tool, value)
    if home:
        assert found['wrong_tool']['tool'] == home and found['error']
    elif invalid:
        assert found['wrong_tool']['tool'] is None and 'valid IP' in found['error']
    else:
        assert found is None
