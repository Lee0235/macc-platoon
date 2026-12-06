"""Stage 9.6.1 compatibility regression guard.

Two fronts, both discovered in the field on the Stage 9.5 native run:

1. ns-3.38 build target naming: ``./ns3 build scratch_macc-stageNN`` fails with
   "Target to build does not exist"; the CMake target is the scratch program
   name ``macc-stageNN``.
2. Stage 9.5 provenance/service defects: ``verify.py`` reads ``online_core.hpp``
   while ``cli.py`` writes ``online_core95.hpp``, and ``service.py`` calls
   ``read_csv(state.csv)`` without the expected column list.

The tests are adapted from the hotfix payload in two documented ways
(see ``PATCH_DEVIATIONS_STAGE961.md``):

* the ``scratch_`` assertion runs on comment-stripped source, because this tree
  deliberately keeps explanatory comments that quote the wrong name;
* the Stage 9.6 entry is skipped when ``stage96`` is absent, because Stage 9.6
  itself was never merged into this repository.
"""
from __future__ import annotations

import ast
import io
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# module name -> source file; the ns-3.38 build target is 'macc-' + module
STAGES = {
    'stage9': 'src/macc_platoon/stage9/stage92.py',
    'stage93': 'src/macc_platoon/stage93/cli.py',
    'stage94': 'src/macc_platoon/stage94/cli.py',
    'stage95': 'src/macc_platoon/stage95/cli.py',
    'stage96': 'src/macc_platoon/stage96/cli.py',
}


def code_only(text: str) -> str:
    """Drop COMMENT tokens so that prose about a wrong literal is not a hit."""
    kept = [t for t in tokenize.generate_tokens(io.StringIO(text).readline)
            if t.type != tokenize.COMMENT]
    out = tokenize.untokenize(kept)
    return out.decode('utf-8') if isinstance(out, (bytes, bytearray)) else out


def content(path: str) -> str:
    text = (ROOT / path).read_text(encoding='utf-8')
    ast.parse(text)
    return text


@pytest.mark.parametrize('stage,path', sorted(STAGES.items()))
def test_ns3_build_target_is_the_scratch_program_name(stage, path):
    target = 'macc-' + stage
    if not (ROOT / path).is_file():
        pytest.skip('%s module is not part of this tree; target unguarded' % stage)
    src = content(path)
    assert ("'build','%s'" % target) in src or ("'build', '%s'" % target) in src, path
    assert ('scratch_%s' % target) not in code_only(src), path


def test_stage95_uses_its_own_snapshotted_core():
    text = content('src/macc_platoon/stage95/verify.py')
    assert "digest((root/'online_core95.hpp').read_bytes())" in text
    assert "digest((root/'online_core.hpp').read_bytes())" not in text


def test_stage95_service_supplies_schema_to_read_csv():
    src = content('src/macc_platoon/stage95/service.py')
    assert "expected=expected_states(read_csv(arm/'states.csv'))" not in src
    assert "SERVICE_STATE_COLUMNS=" in src
    assert ("expected=expected_states(read_csv(arm/'states.csv',"
            "SERVICE_STATE_COLUMNS))") in src
