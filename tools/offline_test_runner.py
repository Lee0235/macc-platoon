"""Offline test runner for MACC-Platoon.

Provides a minimal `pytest` shim (only the API the project's tests use:
`pytest.raises`, `pytest.fixture`, `pytest.mark`, `pytest.skip`, `pytest.approx`)
and discovers/runs every `test_*` function in the project's tests/ directory.

Used because PyPI is unreachable in this sandbox, so the real pytest package
cannot be installed. The shim intentionally mirrors pytest's pass/fail
semantics for the narrow subset the suite needs.
"""
from __future__ import annotations
import inspect
import io
import re
import sys
import importlib
import importlib.util
import tempfile
import traceback
from pathlib import Path


class _Approx:
    """Comparable stand-in for ``pytest.approx``.

    Returning the raw value (the previous behaviour) made every
    ``x == pytest.approx(y)`` assertion fail on ordinary floating-point noise,
    e.g. ``100-80`` divided by 100 gives 0.19999999999999996, not 0.2.
    Mirrors pytest's rule: relative tolerance 1e-6, or the given ``rel`` /
    ``abs``, and absolute tolerance 1e-12 unless ``abs`` is supplied.
    """

    def __init__(self, expected, rel=None, abs=None):
        self.expected = expected
        self.rel = rel
        self.abs = abs

    def _close(self, actual, expected):
        if isinstance(expected, (list, tuple)):
            return (isinstance(actual, (list, tuple))
                    and len(actual) == len(expected)
                    and all(self._close(a, e) for a, e in zip(actual, expected)))
        if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
            abs_tol = 1e-12 if self.abs is None else self.abs
            rel_tol = 1e-6 if self.rel is None else self.rel
            return abs(actual - expected) <= max(abs_tol, rel_tol * abs(expected))
        return actual == expected

    def __eq__(self, other):
        return self._close(other, self.expected)

    def __repr__(self):
        return f"approx({self.expected!r}, rel={self.rel}, abs={self.abs})"


class _RaisesCtx:
    def __init__(self, expected, match=None):
        self.expected = expected
        self.match = match

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, tb):
        if exc_type is None:
            raise AssertionError(f"Expected exception {self.expected.__name__} not raised")
        if not issubclass(exc_type, self.expected):
            return False  # let unrelated exceptions propagate
        if self.match is not None:
            assert re.search(self.match, str(exc_val)), (
                f"Pattern {self.match!r} not found in {exc_val!r}")
        return True


class _Parametrized:
    """One parametrize decorator: argument names plus the case value tuples."""

    def __init__(self, names, values):
        self.names = names
        self.values = values


class _Mark:
    def parametrize(self, argnames, argvalues, **k):
        names = [n.strip() for n in (
            argnames.split(",") if isinstance(argnames, str) else list(argnames))]

        def deco(func):
            # Stack rather than overwrite so two decorators can be combined.
            cases = getattr(func, "_shim_parametrize", [])
            func._shim_parametrize = cases + [_Parametrized(names, list(argvalues))]
            return func
        return deco

    def skipif(self, *a, **k):
        def deco(func):
            return func
        return deco

    def skip(self, *a, **k):
        def deco(func):
            return func
        return deco


class _Fixture:
    """A project-local ``@pytest.fixture`` definition.

    The decorated function is tagged with this marker so the runner can find
    it by scanning the test module, then evaluate it on demand instead of
    passing it through as a plain callable.
    """

    def __init__(self, func, scope="function"):
        self.func = func
        self.scope = scope
        self.__name__ = getattr(func, "__name__", "fixture")
        self.__doc__ = getattr(func, "__doc__", None)

    def __call__(self, *a, **k):  # pragma: no cover - misuse guard
        raise RuntimeError(
            f"fixture {self.__name__} must be injected, not called directly")


class _CapSys:
    """Minimal ``capsys``: capture stdout/stderr and expose readouterr()."""

    def __init__(self):
        self._out = io.StringIO()
        self._err = io.StringIO()
        self._saved = None

    def start(self):
        self._saved = (sys.stdout, sys.stderr)
        sys.stdout, sys.stderr = self._out, self._err
        return self

    def stop(self):
        if self._saved:
            sys.stdout, sys.stderr = self._saved
            self._saved = None

    def readouterr(self):
        out, err = self._out.getvalue(), self._err.getvalue()
        self._out = io.StringIO()
        self._err = io.StringIO()
        sys.stdout, sys.stderr = self._out, self._err
        return _CapResult(out, err)


class _CapResult:
    def __init__(self, out, err):
        self.out = out
        self.err = err

    def __iter__(self):
        return iter((self.out, self.err))


class _TmpPathFactory:
    """Minimal stand-in for pytest's ``tmp_path_factory``."""

    def __init__(self, root):
        self.root = Path(root)
        self._count = 0

    def mktemp(self, name, numbered=True):
        self._count += 1
        base = self.root / (f"{name}{self._count}" if numbered else name)
        base.mkdir(parents=True, exist_ok=True)
        return base

    def getbasetemp(self):
        return self.root


class _Pytest:
    def raises(self, expected, match=None):
        return _RaisesCtx(expected, match)

    def fixture(self, *a, **k):
        # Support both @pytest.fixture and @pytest.fixture(scope='module').
        scope = k.get("scope", "function")
        if a and callable(a[0]):
            return _Fixture(a[0], scope)

        def deco(func):
            return _Fixture(func, scope)
        return deco

    @property
    def mark(self):
        return _Mark()

    def skip(self, reason=""):
        raise SystemExit(f"SKIP: {reason}")

    def approx(self, value, rel=None, abs=None):
        return _Approx(value, rel, abs)

    def importorskip(self, name):
        try:
            return importlib.import_module(name)
        except ImportError:
            raise SystemExit(f"SKIP (import): {name}")


sys.modules.setdefault("pytest", _Pytest())


def _resolve_args(func, supplied=None, fixtures=None, cache=None, tmp_root=None):
    """Supply the built-in pytest fixtures the suite actually uses.

    ``tmp_path`` (Stage 5 CLI test) and ``tmp_path_factory`` (Stage 8 module
    fixture) are built in. Project-local ``@pytest.fixture`` functions are
    resolved recursively through ``fixtures``; a ``scope='module'`` fixture is
    evaluated once and cached so per-module setup cost is not paid per test.
    Any other parameter is an error, so a silently-skipped fixture can never
    masquerade as a pass.
    """
    supplied = supplied or {}
    fixtures = fixtures or {}
    cache = {} if cache is None else cache
    kwargs = {}
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return kwargs
    for name in params:
        if name in supplied:
            continue
        if name == "tmp_path":
            kwargs[name] = Path(tempfile.mkdtemp(prefix="macc-test-"))
        elif name == "capsys":
            kwargs[name] = _CapSys().start()
        elif name == "tmp_path_factory":
            kwargs[name] = _TmpPathFactory(tmp_root or tempfile.gettempdir())
        elif name in fixtures:
            marker = fixtures[name]
            if marker.scope == "module" and name in cache:
                kwargs[name] = cache[name]
                continue
            inner = _resolve_args(marker.func, None, fixtures, cache, tmp_root)
            value = marker.func(**inner)
            cache[name] = value
            kwargs[name] = value
        else:
            raise RuntimeError(f"unsupported fixture argument: {name}")
    return kwargs


def _expand_params(func):
    """Yield (suffix, extra_kwargs) per case, honouring pytest.mark.parametrize.

    A parametrized test must actually run once per case; silently ignoring the
    marker would report a pass without exercising any transport mode.
    """
    cases = getattr(func, "_shim_parametrize", None)
    if not cases:
        yield "", {}
        return
    combos = [{}]
    for case in cases:
        expanded = []
        for base in combos:
            for values in case.values:
                if len(case.names) == 1:
                    # pytest passes a single-argument case verbatim, even when
                    # the value is a tuple: @parametrize('times', [('1','1')])
                    # binds times == ('1', '1'), it does NOT unpack. Unpacking
                    # here raised a bogus arity error.
                    values = (values,)
                if len(values) != len(case.names):
                    raise RuntimeError(
                        "parametrize arity mismatch in " + func.__name__)
                kw = dict(base)
                kw.update(zip(case.names, values))
                expanded.append(kw)
        combos = expanded
    for kw in combos:
        yield "[" + ",".join(str(v) for v in kw.values()) + "]", kw


def main() -> int:
    project_root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    tests_dir = project_root / "tests"
    src_dir = project_root / "src"
    # Root last so `stage5` (a top-level package added in v0.4.0) imports, while
    # `macc_platoon` still resolves through src/.
    sys.path.insert(0, str(project_root))
    sys.path.insert(0, str(src_dir))
    sys.path.insert(0, str(tests_dir))

    collected = 0
    passed = 0
    failed = 0
    failures = []

    for path in sorted(tests_dir.glob("test_*.py")):
        module_name = path.stem
        spec = importlib.util.spec_from_file_location(module_name, path)
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except Exception as exc:  # module-level import error
            failed += 1
            failures.append((f"{module_name}::<import>", repr(exc)))
            continue

        # Collect project-local fixtures defined in this module.
        fixtures = {n: getattr(module, n) for n in dir(module)
                    if isinstance(getattr(module, n, None), _Fixture)}
        fixture_cache = {}

        # A module-scoped tmp_path_factory must stay stable across the module.
        module_tmp_root = Path(tempfile.mkdtemp(prefix="macc-tmp-root-"))

        for attr in dir(module):
            if not attr.startswith("test_"):
                continue
            func = getattr(module, attr)
            if not callable(func):
                continue
            # A parametrized test counts once per generated case.
            for suffix, extra in _expand_params(func):
                case_name = f"{module_name}::{attr}{suffix}"
                collected += 1
                kwargs = {}
                try:
                    kwargs = {**_resolve_args(func, extra, fixtures,
                                              fixture_cache, module_tmp_root),
                              **extra}
                    func(**kwargs)
                    passed += 1
                except SystemExit as se:
                    failures.append((case_name, f"skipped: {se}"))
                except AssertionError as ae:
                    failed += 1
                    failures.append((case_name, f"AssertionError: {ae}"))
                except Exception as exc:
                    failed += 1
                    failures.append((case_name,
                                     f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"))
                finally:
                    # A capsys test replaces the process streams; always give
                    # them back or the runner's own report would be swallowed.
                    for value in kwargs.values():
                        if isinstance(value, _CapSys):
                            value.stop()

    print(f"\n{'='*60}")
    print(f"OFFLINE TEST RUN  (pytest shim)  ->  collected={collected} "
          f"passed={passed} failed={failed}")
    print(f"{'='*60}")
    if failures:
        print("FAILURES:")
        for name, detail in failures:
            print(f"  - {name}: {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
