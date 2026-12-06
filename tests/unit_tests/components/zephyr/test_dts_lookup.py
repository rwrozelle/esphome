"""Tests for reading a board's devicetree with Zephyr's own devicetree step."""

from collections.abc import Callable, Hashable, Iterator
import json
import logging
import os
from pathlib import Path
import pickle
import re
import subprocess
import sys
import time
from types import ModuleType, SimpleNamespace
from typing import Any
from unittest import mock

import pytest

from esphome.components.zephyr import dts_lookup
from esphome.components.zephyr.const import (
    KEY_BOARD_EDT_CACHE,
    KEY_BOARD_LOOKUP_CACHE,
    KEY_ZEPHYR,
)
from esphome.components.zephyr.dts_lookup import (
    _bus_node_labels,
    _cached_for_board,
    _DtsReadError,
    _load_edtlib,
    get_console_uart_label,
    get_edt,
    get_rng_node_label,
    get_watchdog_node_label,
    resolve_uart_node_label,
)
from esphome.components.zephyr.variants import (
    NRF_CONNECT_SDK,
    ZEPHYR_MAINLINE,
    ZephyrManifest,
    ZephyrVariant,
)
import esphome.config_validation as cv
from esphome.const import (
    CONF_ENVIRONMENT_VARIABLES,
    CONF_ESPHOME,
    KEY_CORE,
    KEY_FRAMEWORK_VERSION,
    KEY_TARGET_PLATFORM,
)
from esphome.core import CORE, EsphomeError

BOARD = "xiao_stm32c5"
TOOLCHAIN = "arm-zephyr-eabi"
SDK = Path("/sdk")
# What package_helper writes to stderr on every run
NOTICE = "Loading Zephyr module(s) (Zephyr base): zephyr_default:dts\n"


class _Step:
    """Fakes for the workspace, the toolchain and the CMake run of Zephyr's dts step."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.workspace = tmp_path / "frameworks" / "zephyr-v4.5.0"
        self.python = tmp_path / "penvs" / "zephyr-v4.5.0" / "bin" / "python"
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.edtlib_bases: list[Path] = []
        self.installed: list[tuple[Path, str]] = []
        # What the run does: write this pickle, return this process
        self.edt: Any = {"nodes": 1}
        self.result = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        self.raises: Exception | None = None
        # Zephyr before 4.5 (NCS 3.4, silabs) writes no dts_bindings_used.txt
        self.writes_bindings = True
        self.monkeypatch = monkeypatch
        # The step's inputs, older than any run; a space, "#" or "$" in a path is
        # escaped in zephyr.dts.d
        self.empty_c = tmp_path / "misc" / "empty_file.c"
        self.dts = tmp_path / "boards dir" / f"{BOARD}.dts"
        self.dtsi = tmp_path / "soc #2 $x" / "soc.dtsi"
        self.binding = tmp_path / "bindings" / "st,stm32-uart.yaml"
        self.west_config = self.workspace / ".west" / "config"
        self.gen_edt = self.workspace / "zephyr" / "scripts" / "dts" / "gen_edt.py"
        # The board's main folder and a board extension's, in build_info.yml
        self.board_dirs = [self.dts.parent, tmp_path / "extension" / BOARD]
        self.board_ymls = [d / "board.yml" for d in self.board_dirs]
        self.revision = self.dts.parent / "revision.cmake"
        self.pre_dt_board = self.dts.parent / "pre_dt_board.cmake"
        # Sources named relative to the app folder in zephyr.dts.d
        self.relative_sources: list[str] = []
        inputs = (
            self.empty_c,
            self.dts,
            self.dtsi,
            self.binding,
            self.gen_edt,
            self.west_config,
            *self.board_ymls,
            self.revision,
            self.pre_dt_board,
        )
        for path in inputs:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("")
            touch(path, -1000)
        CORE.build_path = tmp_path / "build"
        CORE.config_path = tmp_path / "test.yaml"
        CORE.config = {CONF_ESPHOME: {CONF_ENVIRONMENT_VARIABLES: {}}}
        monkeypatch.setattr(
            dts_lookup, "zephyr_variant", lambda: SimpleNamespace(toolchain=TOOLCHAIN)
        )
        monkeypatch.setattr(
            dts_lookup, "build_workspace", lambda: (ZEPHYR_MAINLINE, "v4.5.0")
        )
        monkeypatch.setattr(
            dts_lookup, "get_build_paths", lambda *_: (self.python, self.workspace)
        )
        monkeypatch.setattr(dts_lookup, "install_toolchain", self._install)
        monkeypatch.setattr(dts_lookup, "_load_edtlib", self.edtlib_bases.append)
        monkeypatch.setattr(subprocess, "run", self._run)

    def _install(self, framework_path: Path, toolchain: str) -> Path:
        self.installed.append((framework_path, toolchain))
        return SDK

    def _run(self, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        self.calls.append((cmd, kwargs))
        if self.raises is not None:
            raise self.raises
        if self.edt is not None:
            out = Path(cmd[cmd.index("-B") + 1]) / "zephyr"
            out.mkdir(parents=True, exist_ok=True)
            data = self.edt if isinstance(self.edt, bytes) else pickle.dumps(self.edt)
            (out / "edt.pickle").write_bytes(data)
            dts, dtsi = (make_escape(p) for p in (self.dts, self.dtsi))
            relative = "".join(f" \\\n {s}" for s in self.relative_sources)
            (out / "zephyr.dts.d").write_text(
                f"empty_file.o: {self.empty_c} \\\n {dts} \\\n {dtsi}{relative}\n"
            )
            if self.writes_bindings:
                (out / "dts_bindings_used.txt").write_text(f"{self.binding}\n")
            # CMake-style paths, as Zephyr writes them
            paths = "".join(f"\n     - '{d.as_posix()}'" for d in self.board_dirs)
            (out.parent / "build_info.yml").write_text(
                f"cmake:\n  board:\n    name: '{BOARD}'\n    path:{paths}\n"
            )
        return self.result


def make_escape(path: Path) -> str:
    """`path` as GCC writes it in a dependency file."""
    return str(path).replace(" ", "\\ ").replace("#", "\\#").replace("$", "$$")


def touch(path: Path, offset: float) -> None:
    """Set `path`'s time to now plus `offset` seconds."""
    when = time.time() + offset
    os.utime(path, (when, when))


@pytest.fixture
def step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Step]:
    CORE.data[KEY_ZEPHYR] = {KEY_BOARD_EDT_CACHE: {}}
    # The lookup sets the configured environment variables in os.environ
    with mock.patch.dict(os.environ):
        yield _Step(tmp_path, monkeypatch)


def test_get_edt_runs_zephyrs_dts_step(step: _Step) -> None:
    """package_helper runs the dts module as the build does, with the SDK's compiler."""
    assert get_edt(BOARD) == {"nodes": 1}

    build_dir = CORE.relative_build_path(".zephyr_dts")
    [(cmd, kwargs)] = step.calls
    assert cmd == [
        str(step.python.with_name(f"cmake{step.python.suffix}")),
        f"-DBOARD={BOARD}",
        f"-DWEST_PYTHON={step.python}",
        "-S",
        str(build_dir / "app"),
        "-B",
        str(build_dir),
        "-DMODULES=dts",
        "-P",
        str(step.workspace / "zephyr" / "cmake" / "package_helper.cmake"),
    ]
    assert (build_dir / "app" / "prj.conf").read_text() == ""
    assert kwargs["cwd"] == step.workspace
    assert kwargs["env"]["ZEPHYR_SDK_INSTALL_DIR"] == str(SDK)
    assert kwargs["env"]["ZEPHYR_TOOLCHAIN_VARIANT"] == "zephyr"
    assert kwargs["env"]["ZEPHYR_BASE"] == str(step.workspace / "zephyr")
    assert step.installed == [(step.workspace, TOOLCHAIN)]
    # Before unpickling: edt.pickle's classes come from the workspace's edtlib
    assert step.edtlib_bases == [step.workspace / "zephyr"]


def test_get_edt_with_a_relative_build_path(
    step: _Step, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CMake runs in the workspace, so it gets the build folder as an absolute path."""
    monkeypatch.chdir(tmp_path)
    CORE.build_path = Path("build")

    assert get_edt(BOARD) == {"nodes": 1}

    [(cmd, _)] = step.calls
    build_dir = tmp_path / "build" / ".zephyr_dts"
    assert cmd[cmd.index("-S") + 1] == str(build_dir / "app")
    assert cmd[cmd.index("-B") + 1] == str(build_dir)


def test_get_edt_uses_the_configured_environment(
    step: _Step, monkeypatch: pytest.MonkeyPatch
) -> None:
    """esphome.environment_variables reach the step before core sets them; as in the
    build, they win over the process environment and ESPHome's own variables win
    over them."""
    monkeypatch.setenv("EXTRA_DTC_OVERLAY_FILE", "process.overlay")
    _configured_env().update(
        EXTRA_DTC_OVERLAY_FILE="configured.overlay",
        ZEPHYR_TOOLCHAIN_VARIANT="gnuarmemb",
        PATH="configured-path",
    )

    get_edt(BOARD)

    [(_, kwargs)] = step.calls
    env = kwargs["env"]
    assert env["EXTRA_DTC_OVERLAY_FILE"] == "configured.overlay"
    assert env["ZEPHYR_TOOLCHAIN_VARIANT"] == "zephyr"
    assert env["PATH"] == os.pathsep.join((str(step.python.parent), "configured-path"))


def test_get_edt_is_read_once_per_board(step: _Step) -> None:
    first = get_edt(BOARD)
    assert get_edt(BOARD) is first
    get_edt("nucleo_c562re")
    assert [cmd[1] for cmd, _ in step.calls] == [
        f"-DBOARD={BOARD}",
        "-DBOARD=nucleo_c562re",
    ]


@pytest.mark.parametrize(
    ("stderr", "logged"),
    [
        (NOTICE + "unit address\n", "Zephyr's devicetree step: unit address"),
        (NOTICE, None),
    ],
)
def test_get_edt_logs_zephyrs_warnings_at_debug(
    step: _Step, caplog: pytest.LogCaptureFixture, stderr: str, logged: str | None
) -> None:
    """Zephyr's warnings, without its loading notice; nothing when only the notice."""
    step.result = subprocess.CompletedProcess([], 0, stdout="", stderr=stderr)
    with caplog.at_level(logging.DEBUG, logger=dts_lookup.__name__):
        get_edt(BOARD)
    messages = [
        r.getMessage()
        for r in caplog.records
        if r.name == dts_lookup.__name__
        and r.getMessage().startswith("Zephyr's devicetree step:")
    ]
    assert messages == ([logged] if logged else [])


def _timeout(step: _Step) -> None:
    step.raises = subprocess.TimeoutExpired("cmake", 120)


def _no_cmake(step: _Step) -> None:
    step.raises = FileNotFoundError("no cmake")


def _cmake_error(step: _Step) -> None:
    step.result = subprocess.CompletedProcess(
        [], 1, stdout="", stderr=NOTICE + "CMake Error: Invalid BOARD\n"
    )


def _silent_failure(step: _Step) -> None:
    step.edt = None
    step.result = subprocess.CompletedProcess([], 2, stdout="", stderr=NOTICE)


def _stdout_only_failure(step: _Step) -> None:
    """The end of stdout when stderr has only the notice."""
    stdout = "".join(f"line {i}\n" for i in range(1, 13))
    step.edt = None
    step.result = subprocess.CompletedProcess([], 1, stdout=stdout, stderr=NOTICE)


def _denied(method: str) -> Callable[[_Step], None]:
    """A build folder the user can't write to: Path.`method` fails."""

    def _setup(step: _Step) -> None:
        def _raise(*args: Any, **kwargs: Any) -> None:
            raise PermissionError("denied")

        step.monkeypatch.setattr(Path, method, _raise)

    return _setup


def _no_pickle(step: _Step) -> None:
    step.edt = None


def _broken_pickle(step: _Step) -> None:
    step.edt = b"not a pickle"


def _stale_pickle(step: _Step) -> None:
    """A run that writes no pickle leaves an earlier run's."""
    out = CORE.relative_build_path(".zephyr_dts") / "zephyr"
    out.mkdir(parents=True)
    (out / "edt.pickle").write_bytes(pickle.dumps({"nodes": "earlier board"}))
    step.edt = None


@pytest.mark.parametrize(
    ("setup", "message"),
    [
        (_timeout, "Zephyr's devicetree step timed out"),
        (_no_cmake, "can't run CMake: no cmake"),
        (_cmake_error, "CMake Error: Invalid BOARD"),
        (_silent_failure, "CMake exit code 2"),
        (_stdout_only_failure, "line 3\nline 4\n(.|\n)*line 12$"),
        pytest.param(
            _denied("unlink"), "can't prepare the run: denied", id="unlink_denied"
        ),
        pytest.param(
            _denied("mkdir"), "can't prepare the run: denied", id="mkdir_denied"
        ),
        pytest.param(
            _denied("touch"), "can't prepare the run: denied", id="touch_denied"
        ),
        (_no_pickle, "can't read .*edt.pickle: "),
        (_broken_pickle, "can't read .*edt.pickle: "),
        (_stale_pickle, "can't read .*edt.pickle: "),
    ],
)
def test_get_edt_failures(
    step: _Step, setup: Callable[[_Step], None], message: str
) -> None:
    setup(step)
    with pytest.raises(
        EsphomeError, match=f"Can't read the devicetree of board '{BOARD}': {message}"
    ):
        get_edt(BOARD)
    assert BOARD not in CORE.data[KEY_ZEPHYR][KEY_BOARD_EDT_CACHE]


def _second_build(board: str = BOARD) -> Any:
    """`board`'s devicetree in a new build: the per-build cache is empty."""
    CORE.data[KEY_ZEPHYR][KEY_BOARD_EDT_CACHE] = {}
    return get_edt(board)


def test_get_edt_reuses_the_last_run(step: _Step) -> None:
    """A new build with no input changed loads the last run's pickle without CMake."""
    get_edt(BOARD)
    step.edt = {"nodes": "not read"}
    assert _second_build() == {"nodes": 1}
    assert len(step.calls) == 1
    # Still loaded before unpickling
    assert step.edtlib_bases == [step.workspace / "zephyr"] * 2


@pytest.mark.parametrize("name", ["revision", "pre_dt_board"])
def test_get_edt_reuses_a_board_without_the_cmake_file(step: _Step, name: str) -> None:
    """Most boards have none; Zephyr then doesn't read it."""
    getattr(step, name).unlink()
    get_edt(BOARD)
    _second_build()
    assert len(step.calls) == 1


@pytest.mark.parametrize("name", ["revision", "pre_dt_board"])
def test_get_edt_reruns_when_the_cmake_file_is_added(
    step: _Step, caplog: pytest.LogCaptureFixture, name: str
) -> None:
    path: Path = getattr(step, name)
    path.unlink()
    get_edt(BOARD)
    # Written before the last run, so only the input list shows it
    path.write_text("", encoding="utf-8")
    touch(path, -10)
    with caplog.at_level(logging.INFO, logger=dts_lookup.__name__):
        _second_build()
    assert len(step.calls) == 2
    assert re.search(
        f"input files added or gone: .*{path.name}$", caplog.text, re.MULTILINE
    )


def _relative_source(step: _Step) -> Path:
    """Zephyr's preprocessor runs in the app folder, so a relative path in
    zephyr.dts.d is relative to it."""
    overlay = CORE.relative_build_path(".zephyr_dts") / "app" / "my.overlay"
    step.relative_sources = [overlay.name]
    return overlay


def _board_aliases(relative: bool) -> Callable[[_Step], Path]:
    """Zephyr includes the ZEPHYR_BOARD_ALIASES file to pick the board; a relative
    one from the workspace, where CMake runs."""

    def _setup(step: _Step) -> Path:
        aliases = step.workspace / "aliases.cmake"
        step.monkeypatch.setenv(
            "ZEPHYR_BOARD_ALIASES", aliases.name if relative else str(aliases)
        )
        return aliases

    return _setup


@pytest.mark.parametrize(
    "setup",
    [_relative_source, _board_aliases(False), _board_aliases(True)],
    ids=["relative_source", "board_aliases", "relative_board_aliases"],
)
def test_get_edt_watches_each_input_from_its_folder(
    step: _Step,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    setup: Callable[[_Step], Path],
) -> None:
    """The file is found from the right folder, not ESPHome's working folder: the
    next build reuses the run, and one after a change to the file reruns it."""
    path = setup(step)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")
    touch(path, -1000)
    monkeypatch.chdir(tmp_path)
    get_edt(BOARD)
    _second_build()
    assert len(step.calls) == 1
    touch(path, 10)
    _second_build()
    assert len(step.calls) == 2


def _out_dir() -> Path:
    return CORE.relative_build_path(".zephyr_dts") / "zephyr"


def _build_info() -> Path:
    return CORE.relative_build_path(".zephyr_dts") / "build_info.yml"


def _args_file() -> Path:
    return CORE.relative_build_path(".zephyr_dts") / "esphome_dts_args.json"


def _configured_env() -> dict[str, str]:
    return CORE.config[CONF_ESPHOME][CONF_ENVIRONMENT_VARIABLES]


def _edit_args(**changes: Any) -> None:
    args = json.loads(_args_file().read_text())
    _args_file().write_text(json.dumps(args | changes))


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (
            lambda s: touch(s.dts, 10),
            re.escape(str(Path("boards dir") / f"{BOARD}.dts")) + " changed",
        ),
        (lambda s: touch(s.dtsi, 10), "soc.dtsi changed"),
        (lambda s: touch(s.binding, 10), "st,stm32-uart.yaml changed"),
        (lambda s: touch(s.gen_edt, 10), "gen_edt.py changed"),
        # The board's default revision, and so its overlay files
        (
            lambda s: touch(s.board_ymls[0], 10),
            re.escape(str(Path("boards dir") / "board.yml")) + " changed",
        ),
        (
            lambda s: touch(s.board_ymls[1], 10),
            re.escape(str(Path("extension") / BOARD / "board.yml")) + " changed",
        ),
        (lambda s: touch(s.revision, 10), "revision.cmake changed"),
        # Zephyr then picks another revision; a gone file has no time to compare
        (
            lambda s: s.revision.unlink(),
            "input files added or gone: .*revision.cmake$",
        ),
        # Included before the dts module, so its flags and overlays count
        (lambda s: touch(s.pre_dt_board, 10), "pre_dt_board.cmake changed"),
        (
            lambda s: s.pre_dt_board.unlink(),
            "input files added or gone: .*pre_dt_board.cmake$",
        ),
        # A project was fetched
        (
            lambda s: touch(s.west_config, 10),
            re.escape(str(Path(".west") / "config")) + " changed",
        ),
        (lambda s: s.dtsi.unlink(), "can't check .*soc.dtsi: "),
        (lambda s: _args_file().unlink(), "no finished earlier run$"),
        (
            lambda s: _args_file().write_text("{"),
            "can't read .*esphome_dts_args.json: Expecting",
        ),
        # Another version's fields
        (
            lambda s: _args_file().write_text('{"cmd": []}'),
            "esphome_dts_args.json has unexpected contents$",
        ),
        (
            lambda s: _args_file().write_text("[]"),
            "esphome_dts_args.json has unexpected contents$",
        ),
        (
            lambda s: _edit_args(inputs=5),
            "esphome_dts_args.json has unexpected contents$",
        ),
        (
            lambda s: _edit_args(inputs=[5]),
            "esphome_dts_args.json has unexpected contents$",
        ),
        (lambda s: _edit_args(cmd=[]), "the board or CMake arguments changed$"),
        (
            lambda s: s.monkeypatch.setenv("EXTRA_DTC_OVERLAY_FILE", "b.overlay"),
            "the environment changed$",
        ),
        (
            lambda s: _configured_env().update(EXTRA_DTC_OVERLAY_FILE="b.overlay"),
            "the environment changed$",
        ),
        (
            lambda s: (_out_dir() / "edt.pickle").unlink(),
            "the last run's output is incomplete: .*edt.pickle",
        ),
        (
            lambda s: (_out_dir() / "zephyr.dts.d").unlink(),
            "the last run's output is incomplete: .*zephyr.dts.d",
        ),
        (
            lambda s: (_out_dir() / "zephyr.dts.d").write_text("garbage\n"),
            "the last run's output is incomplete: zephyr.dts.d lists no sources$",
        ),
        (
            lambda s: (_out_dir() / "dts_bindings_used.txt").unlink(),
            "input files added or gone: .*st,stm32-uart.yaml$",
        ),
        (
            lambda s: _build_info().unlink(),
            "the last run's output is incomplete: .*build_info.yml",
        ),
        (
            lambda s: _build_info().write_text("cmake: {}\n"),
            "build_info.yml lists no board folder: KeyError",
        ),
        (
            lambda s: _build_info().write_text("cmake:\n  board:\n    path: []\n"),
            "build_info.yml lists no board folder$",
        ),
        (
            lambda s: _build_info().write_text("cmake:\n  board:\n    path: [1]\n"),
            "build_info.yml lists no board folder$",
        ),
        (
            lambda s: _build_info().write_text(""),
            "build_info.yml lists no board folder: TypeError",
        ),
        (
            lambda s: _build_info().write_text("[1"),
            "build_info.yml lists no board folder: ParserError",
        ),
        (
            lambda s: (_out_dir() / "edt.pickle").write_bytes(b"not a pickle"),
            "can't read .*edt.pickle: ",
        ),
        # Corrupt in a way that raises TypeError, not UnpicklingError
        (
            lambda s: (_out_dir() / "edt.pickle").write_bytes(b"}]]s."),
            "can't read .*edt.pickle: .*'list'",
        ),
    ],
)
def test_get_edt_reruns_when_an_input_changed(
    step: _Step,
    caplog: pytest.LogCaptureFixture,
    change: Callable[[_Step], None],
    reason: str,
) -> None:
    get_edt(BOARD)
    change(step)
    step.edt = {"nodes": 2}
    with caplog.at_level(logging.INFO, logger=dts_lookup.__name__):
        assert _second_build() == {"nodes": 2}
    assert len(step.calls) == 2
    assert any(
        r.levelno == logging.INFO
        and re.search(
            f"^Reading the devicetree of board {BOARD}: .*{reason}", r.getMessage()
        )
        for r in caplog.records
    )


def test_get_edt_reruns_for_another_board(step: _Step) -> None:
    """The rerun's arguments are saved, so the build after it reuses it."""
    get_edt(BOARD)
    _second_build("nucleo_c562re")
    _second_build("nucleo_c562re")
    assert [cmd[1] for cmd, _ in step.calls] == [
        f"-DBOARD={BOARD}",
        "-DBOARD=nucleo_c562re",
    ]


def test_get_edt_reuses_a_run_without_the_bindings_list(
    step: _Step, caplog: pytest.LogCaptureFixture
) -> None:
    step.writes_bindings = False
    get_edt(BOARD)
    _second_build()
    assert len(step.calls) == 1
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_get_edt_drops_the_bindings_list_of_an_earlier_run(step: _Step) -> None:
    """A run on an SDK that writes none doesn't take the list an earlier one left."""
    get_edt(BOARD)
    step.writes_bindings = False
    _second_build("nucleo_c562re")
    assert str(step.binding) not in _args_file().read_text()
    _second_build("nucleo_c562re")
    assert len(step.calls) == 2


@pytest.mark.parametrize(
    "name",
    [
        "PWD",
        "OLDPWD",
        "HOSTNAME",
        "SHLVL",
        "_",
        "SSH_CONNECTION",
        "VSCODE_IPC_HOOK_CLI",
        "WSL_INTEROP",
        "TERM_SESSION_ID",
        "WT_SESSION",
        "EFC_1404_1592913036",
    ],
)
def test_get_edt_reuses_across_sessions(
    step: _Step, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """Session variables Zephyr doesn't read don't cause a rerun."""
    monkeypatch.setenv(name, "first session")
    get_edt(BOARD)
    monkeypatch.setenv(name, "second session")
    _second_build()
    assert len(step.calls) == 1


def test_get_edt_saves_no_environment_values(
    step: _Step, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a hash of the environment is written; it may hold secrets."""
    monkeypatch.setenv("SOME_TOKEN", "secret-value")
    get_edt(BOARD)
    assert "secret-value" not in _args_file().read_text()


def test_get_edt_failed_run_leaves_nothing_to_reuse(step: _Step) -> None:
    """A run that fails after Zephyr wrote edt.pickle; the next build runs again."""
    get_edt(BOARD)
    touch(step.dts, 10)
    _cmake_error(step)
    with pytest.raises(EsphomeError, match="Invalid BOARD"):
        _second_build()
    assert not _args_file().exists()
    assert (_out_dir() / "edt.pickle").exists()

    step.result = subprocess.CompletedProcess([], 0, stdout="", stderr="")
    _second_build()
    assert len(step.calls) == 3


def test_get_edt_when_the_run_args_cant_be_saved(
    step: _Step, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The devicetree is still returned; only the next build pays a rerun."""

    def _fail(path: Path, text: str) -> None:
        raise EsphomeError(f"Could not write file at {path}") from OSError("disk full")

    monkeypatch.setattr(dts_lookup, "write_file", _fail)
    assert get_edt(BOARD) == {"nodes": 1}
    assert "disk full); the next build reads the devicetree again" in caplog.text
    _second_build()
    assert len(step.calls) == 2


def test_get_edt_when_the_input_files_cant_be_listed(
    step: _Step, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The devicetree is still returned; only the next build pays a rerun."""

    def _fail(out_dir: Path, app_dir: Path) -> list[Path]:
        raise ValueError("zephyr.dts.d lists no sources")

    monkeypatch.setattr(dts_lookup, "_input_files", _fail)
    assert get_edt(BOARD) == {"nodes": 1}
    assert not _args_file().exists()
    assert (
        "Can't list the devicetree step's input files (zephyr.dts.d lists no "
        "sources); the next build reads the devicetree again"
    ) in caplog.text


def test_get_edt_without_a_variant() -> None:
    CORE.data[KEY_ZEPHYR] = {}
    with pytest.raises(EsphomeError, match="This build has no Zephyr variant"):
        get_edt(BOARD)


# ---------------------------------------------------------------------------
# _load_edtlib
# ---------------------------------------------------------------------------


def _edtlib_src(base: Path) -> Path:
    src = base / "scripts" / "dts" / "python-devicetree" / "src"
    src.mkdir(parents=True)
    return src


def test_load_edtlib_imports_the_workspace_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = _edtlib_src(tmp_path)
    (src / "devicetree").mkdir()
    (src / "devicetree" / "__init__.py").write_text("")
    (src / "devicetree" / "edtlib.py").write_text(f"WHERE = {str(src)!r}\n")
    # Copies, so another workspace's loaded copy is dropped and the test leaves none
    monkeypatch.setattr(
        sys, "modules", {**sys.modules, "devicetree": ModuleType("devicetree")}
    )
    monkeypatch.setattr(sys, "path", list(sys.path))

    assert str(src) == _load_edtlib(tmp_path).WHERE
    assert str(src.resolve()) not in sys.path


def test_load_edtlib_with_a_broken_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _edtlib_src(tmp_path)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(sys, "modules", dict(sys.modules))
    with pytest.raises(_DtsReadError, match="can't load edtlib from .*: "):
        _load_edtlib(tmp_path)


def test_load_edtlib_without_the_workspace_copy(tmp_path: Path) -> None:
    with pytest.raises(_DtsReadError, match="has no devicetree library"):
        _load_edtlib(tmp_path)


def test_cached_for_board_builds_once_per_board_and_name() -> None:
    CORE.data[KEY_ZEPHYR] = {}
    built: list[tuple[str, Hashable]] = []

    def lookup(board: str, name: Hashable, value: object) -> object:
        def build() -> object:
            built.append((board, name))
            return value

        return _cached_for_board(board, name, build, None)

    for _ in range(2):
        assert lookup(BOARD, "a", [1]) == [1]
        # A different name or board is a different lookup
        assert lookup(BOARD, ("b", "x"), [2]) == [2]
        assert lookup("other_board", "a", [3]) == [3]
        # None is a result too
        assert lookup(BOARD, "none", None) is None
    assert built == [
        (BOARD, "a"),
        (BOARD, ("b", "x")),
        ("other_board", "a"),
        (BOARD, "none"),
    ]


def test_cached_for_board_keeps_nothing_when_build_raises() -> None:
    CORE.data[KEY_ZEPHYR] = {}

    def build() -> object:
        raise EsphomeError("no devicetree")

    with pytest.raises(EsphomeError, match="no devicetree"):
        _cached_for_board(BOARD, "a", build, None)
    assert CORE.data[KEY_ZEPHYR][KEY_BOARD_LOOKUP_CACHE] == {}


class _FakeNode:
    def __init__(
        self,
        labels: list[str],
        buses: list[str],
        status: str = "okay",
        path: str = "/soc/serial@40004400",
        compats: list[str] | None = None,
        aliases: list[str] | None = None,
        binding_path: str | None = None,
    ) -> None:
        self.labels = labels
        self.buses = buses
        self.status = status
        self.path = path
        self.compats = compats or []
        self.aliases = aliases or []
        self.binding_path = binding_path


class _FakeEdt:
    def __init__(
        self, nodes: list[_FakeNode], chosen_nodes: dict[str, _FakeNode]
    ) -> None:
        self._nodes = nodes
        self.chosen_nodes = chosen_nodes
        self.label2node = {label: node for node in nodes for label in node.labels}
        self.scans = 0

    @property
    def nodes(self) -> list[_FakeNode]:
        self.scans += 1
        return self._nodes

    def chosen_node(self, name: str) -> _FakeNode | None:
        return self.chosen_nodes.get(name)


@pytest.fixture
def board_edt(monkeypatch: pytest.MonkeyPatch) -> Callable[..., _FakeEdt]:
    """Give every board the devicetree passed in."""

    def _set(
        nodes: list[_FakeNode], chosen_nodes: dict[str, _FakeNode] | None = None
    ) -> _FakeEdt:
        CORE.data[KEY_ZEPHYR] = {}
        edt = _FakeEdt(nodes, chosen_nodes or {})
        monkeypatch.setattr(dts_lookup, "get_edt", lambda board: edt)
        return edt

    return _set


def _uart(label: str, status: str = "okay") -> _FakeNode:
    return _FakeNode([label], ["uart"], status)


def test_bus_node_labels_enabled_first(board_edt: Callable[..., _FakeEdt]) -> None:
    board_edt(
        [
            _uart("usart3", "disabled"),
            _uart("usart10"),
            _uart("usart2"),
            _uart("lpuart1"),
            _uart("usart10", "disabled"),
            _uart("usart1", "disabled"),
            # Another bus
            _FakeNode(["i2c1"], ["i2c"]),
        ]
    )
    # Numbers compare as numbers: usart2 before usart10
    assert _bus_node_labels(BOARD, "uart") == [
        "lpuart1",
        "usart2",
        "usart10",
        "usart1",
        "usart3",
    ]
    assert _bus_node_labels(BOARD, "i2c") == ["i2c1"]


@pytest.mark.parametrize(
    ("chosen_as", "listed"),
    [
        ((), "/soc/serial@40004800"),
        (("zephyr,console",), "/soc/serial@40004800 (zephyr,console)"),
        # Every name a node is chosen as
        (
            ("zephyr,console", "zephyr,shell-uart"),
            "/soc/serial@40004800 (zephyr,console, zephyr,shell-uart)",
        ),
    ],
)
def test_bus_nodes_without_a_label_warn_once(
    board_edt: Callable[..., _FakeEdt],
    caplog: pytest.LogCaptureFixture,
    chosen_as: tuple[str, ...],
    listed: str,
) -> None:
    chosen = _FakeNode([], ["uart"], path="/soc/serial@40004800")
    edt = board_edt(
        [
            _uart("usart1"),
            _FakeNode([], ["uart"]),
            chosen,
            # Another bus: not listed
            _FakeNode([], ["i2c"], path="/soc/i2c@40005400"),
        ],
        dict.fromkeys(chosen_as, chosen),
    )
    for _ in range(2):
        assert _bus_node_labels(BOARD, "uart") == ["usart1"]
    message = "ESPHome can't use these uart nodes, which have no label"
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING] == [
        f"Board '{BOARD}': {message}: /soc/serial@40004400, {listed}"
    ]
    assert edt.scans == 1


def _rng(label: str, status: str = "okay") -> _FakeNode:
    return _FakeNode([label], [], status=status, compats=["st,stm32-rng"])


@pytest.mark.parametrize(
    ("nodes", "compat", "expected"),
    [
        # The SoC file ships it disabled; the variant enables it
        ([_FakeNode(["usart1"], []), _rng("rng", "disabled")], "st,stm32-rng", "rng"),
        ([_rng("rng")], "st,stm32-rng", "rng"),
        # A matching node without a label can't be referenced
        (
            [_FakeNode([], [], compats=["st,stm32-rng"]), _rng("rng2")],
            "st,stm32-rng",
            "rng2",
        ),
        ([_FakeNode(["usart1"], [])], "st,stm32-rng", None),
        # Another vendor's compatible
        (
            [_rng("rng"), _FakeNode(["trng"], [], compats=["nxp,els-trng"])],
            "nxp,els-trng",
            "trng",
        ),
    ],
)
def test_rng_node_label(
    board_edt: Callable[..., _FakeEdt],
    nodes: list[_FakeNode],
    compat: str,
    expected: str | None,
) -> None:
    edt = board_edt(nodes)
    # Read once per board and compatible
    for _ in range(2):
        assert get_rng_node_label("nucleo_c5a3zg", compat) == expected
    assert edt.scans == 1


@pytest.mark.parametrize(
    ("entropy", "expected"),
    [
        # Zephyr's own choice, whatever its compatible
        (_FakeNode(["trng"], [], compats=["nxp,els-trng"]), "trng"),
        # One without a label can't be referenced: the compatible's node
        (_FakeNode([], [], compats=["st,stm32-rng"]), "rng"),
    ],
)
def test_rng_node_label_from_zephyr_entropy(
    board_edt: Callable[..., _FakeEdt], entropy: _FakeNode, expected: str
) -> None:
    edt = board_edt([entropy, _rng("rng")], {"zephyr,entropy": entropy})
    assert get_rng_node_label("nucleo_c5a3zg", "st,stm32-rng") == expected
    # The chosen node is read once too
    edt.chosen_nodes = {}
    assert get_rng_node_label("nucleo_c5a3zg", "st,stm32-rng") == expected


_WDT_BINDING: str = "/zephyr/dts/bindings/watchdog/st,stm32-window-watchdog.yaml"


@pytest.mark.parametrize(
    ("nodes", "expected"),
    [
        # The board already aliases watchdog0 to an enabled node
        ([_FakeNode(["wdt0"], [], aliases=["watchdog0"])], ("wdt0", True)),
        ([_FakeNode([], [], aliases=["watchdog0"])], (None, True)),
        # STM32 shape: a watchdog node exists, found by its binding, but nothing
        # aliases it
        (
            [
                _FakeNode(
                    ["uart0"], [], binding_path="/zephyr/dts/bindings/serial/x.yaml"
                ),
                _FakeNode([], [], binding_path=_WDT_BINDING),
                _FakeNode(["wwdg"], [], status="disabled", binding_path=_WDT_BINDING),
            ],
            ("wwdg", False),
        ),
        # An alias on a disabled node doesn't count as working
        (
            [
                _FakeNode(
                    ["wwdg"],
                    [],
                    status="disabled",
                    aliases=["watchdog0"],
                    binding_path=_WDT_BINDING,
                )
            ],
            ("wwdg", False),
        ),
        # The board's alias wins over a guess even when its node is disabled
        (
            [
                _FakeNode(["wdt30"], [], status="disabled", binding_path=_WDT_BINDING),
                _FakeNode(
                    ["wdt31"],
                    [],
                    status="disabled",
                    aliases=["watchdog0"],
                    binding_path=_WDT_BINDING,
                ),
            ],
            ("wdt31", False),
        ),
        # Without an alias, an enabled watchdog before a disabled one listed first
        (
            [
                _FakeNode(["wwdg"], [], status="disabled", binding_path=_WDT_BINDING),
                _FakeNode(["iwdg"], [], binding_path=_WDT_BINDING),
            ],
            ("iwdg", False),
        ),
        ([_FakeNode(["uart0"], [])], (None, False)),
    ],
)
def test_watchdog_node_label(
    board_edt: Callable[..., _FakeEdt],
    nodes: list[_FakeNode],
    expected: tuple[str | None, bool],
) -> None:
    edt = board_edt(nodes)
    assert get_watchdog_node_label("nucleo_c5a3zg") == expected
    scans = edt.scans
    # Read once per board
    assert get_watchdog_node_label("nucleo_c5a3zg") == expected
    assert edt.scans == scans


@pytest.mark.parametrize(
    ("others", "expected", "instead"),
    [
        ([_FakeNode(["iwdg"], [], binding_path=_WDT_BINDING)], "iwdg", "iwdg"),
        ([], None, "no watchdog"),
    ],
)
def test_watchdog_node_label_unlabeled_alias(
    board_edt: Callable[..., _FakeEdt],
    caplog: pytest.LogCaptureFixture,
    others: list[_FakeNode],
    expected: str | None,
    instead: str,
) -> None:
    """A disabled aliased node without a label can't be enabled: the guess, with a warning."""
    aliased = _FakeNode(
        [],
        [],
        status="disabled",
        aliases=["watchdog0"],
        binding_path=_WDT_BINDING,
        path="/soc/watchdog@40003000",
    )
    board_edt([aliased, *others])
    with caplog.at_level(logging.WARNING, logger=dts_lookup.__name__):
        # Warns once however often it is asked
        for _ in range(2):
            assert get_watchdog_node_label("nucleo_c5a3zg") == (expected, False)
    message = (
        "Board 'nucleo_c5a3zg': its watchdog0 alias names /soc/watchdog@40003000, "
        f"which is disabled and has no label to enable it by; using {instead} instead"
    )
    assert [r.getMessage() for r in caplog.records] == [message]


def _console(node: _FakeNode | None) -> dict[str, _FakeNode]:
    return {} if node is None else {"zephyr,console": node}


@pytest.mark.parametrize(
    ("console", "expected"),
    [(_uart("usart2"), "usart2"), (_FakeNode([], []), None), (None, None)],
)
def test_console_uart_label(
    board_edt: Callable[..., _FakeEdt],
    console: _FakeNode | None,
    expected: str | None,
) -> None:
    board_edt([], _console(console))
    assert get_console_uart_label("nucleo_c5a3zg") == expected


@pytest.mark.parametrize(
    ("console", "labels"),
    [
        # UART0 is the console whatever its name
        (_uart("usart2"), ["usart2", "lpuart1", "usart1"]),
        # No console, or one without a label: every UART from UART0
        (None, ["lpuart1", "usart2", "usart1"]),
        (_FakeNode([], []), ["lpuart1", "usart2", "usart1"]),
    ],
)
def test_resolve_uart_node_label(
    board_edt: Callable[..., _FakeEdt], console: _FakeNode | None, labels: list[str]
) -> None:
    """After the console, the UARTs by label, enabled ones first."""
    edt = board_edt(
        [_uart("usart1", "disabled"), _uart("usart2"), _uart("lpuart1")],
        _console(console),
    )
    for _ in range(2):
        assert [
            resolve_uart_node_label("nucleo_c5a3zg", f"UART{i}") for i in range(3)
        ] == labels
    # The UART map is worked out once
    assert edt.scans == 1


def test_resolve_uart_node_label_rejects_a_missing_uart(
    board_edt: Callable[..., _FakeEdt],
) -> None:
    console = _uart("usart2")
    board_edt([console, _uart("lpuart1")], _console(console))
    with pytest.raises(
        EsphomeError,
        match=r"no 'UART2': its devicetree has 2 UART\(s\): UART0=usart2, UART1=lpuart1$",
    ):
        resolve_uart_node_label("nucleo_c5a3zg", "UART2")


def test_resolve_uart_node_label_on_a_board_without_uarts(
    board_edt: Callable[..., _FakeEdt],
) -> None:
    board_edt([])
    with pytest.raises(EsphomeError, match=r"0 UART\(s\): none$"):
        resolve_uart_node_label("nucleo_c5a3zg", "UART0")


# ---------------------------------------------------------------------------
# The board table
# ---------------------------------------------------------------------------

_NCS: ZephyrManifest = ZephyrManifest(
    framework_type="ncs",
    source=NRF_CONNECT_SDK,
    workspace_prefix="ncs",
    default_version="3.4.0",
    min_version=cv.Version(3, 4, 0),
)
_ROW: dict[str, object] = {
    "name": "Nucleo",
    "variant": "STM32C5",
    "console": "usart2",
    "uart": [
        {"name": "lpuart1", "enabled": True},
        {"name": "usart2", "enabled": True},
    ],
    "watchdog": [{"name": "iwdg", "enabled": True, "watchdog0": True}],
    "rng": [{"name": "rng", "enabled": False}],
}


@pytest.fixture
def board_table(
    board_edt: Callable[..., _FakeEdt], monkeypatch: pytest.MonkeyPatch
) -> Callable[..., _FakeEdt]:
    """A platform with a table per framework type: both have BOARD's row, the
    zephyr one also another variant's board and a board NCS lacks. The devicetree
    answers differently."""

    def _set(
        manifest: ZephyrManifest = ZEPHYR_MAINLINE, version: str = "4.5.0"
    ) -> _FakeEdt:
        console = _uart("usart1")
        edt = board_edt(
            [
                console,
                _uart("usart3"),
                _FakeNode(["wwdg"], [], binding_path=_WDT_BINDING),
                _rng("rng2"),
            ],
            _console(console),
        )
        variant = ZephyrVariant(
            name="STM32C5",
            manifest=ZEPHYR_MAINLINE,
            alt_manifests=(_NCS,),
            toolchain=TOOLCHAIN,
            rng_compat="st,stm32-rng",
        )
        monkeypatch.setattr(dts_lookup, "zephyr_variant", lambda: variant)
        monkeypatch.setattr(dts_lookup, "zephyr_manifest", lambda: manifest)
        tables = {
            "zephyr": (
                "4.5.0",
                {
                    BOARD: _ROW,
                    "nucleo_c071rb": {**_ROW, "variant": "STM32C0"},
                    "zephyr_only": _ROW,
                },
            ),
            "ncs": ("3.4.0", {BOARD: _ROW}),
        }
        for framework_type, (table_version, boards) in tables.items():
            name = f"esphome.components.stm32.{framework_type}_boards"
            module = ModuleType(name)
            module.VERSION = table_version
            module.BOARDS = boards
            monkeypatch.setitem(sys.modules, name, module)
        CORE.data[KEY_CORE] = {
            KEY_FRAMEWORK_VERSION: cv.Version.parse(version),
            KEY_TARGET_PLATFORM: "stm32",
        }
        return edt

    return _set


def _lookups(board: str) -> tuple[object, ...]:
    return (
        get_rng_node_label(board, "st,stm32-rng"),
        get_watchdog_node_label(board),
        [resolve_uart_node_label(board, f"UART{i}") for i in range(2)],
    )


@pytest.mark.parametrize(
    ("manifest", "version"), [(ZEPHYR_MAINLINE, "4.5.0"), (_NCS, "3.4.0")]
)
def test_lookups_read_the_board_table(
    board_table: Callable[..., _FakeEdt],
    monkeypatch: pytest.MonkeyPatch,
    manifest: ZephyrManifest,
    version: str,
) -> None:
    board_table(manifest, version)

    def no_devicetree(board: str) -> None:
        raise AssertionError(f"read the devicetree of {board}")

    monkeypatch.setattr(dts_lookup, "get_edt", no_devicetree)
    assert _lookups(BOARD) == ("rng", ("iwdg", True), ["usart2", "lpuart1"])


def test_a_lookup_missing_from_the_board_table_reads_the_devicetree(
    board_table: Callable[..., _FakeEdt],
) -> None:
    edt = board_table()
    # Another compatible's RNG, which the generator never looked up
    assert get_rng_node_label(BOARD, "st,stm32-rng-noirq") is None
    assert edt.scans == 1


@pytest.mark.parametrize(
    ("board", "manifest", "version"),
    [
        # Not in the table
        ("nucleo_c5a3zg", ZEPHYR_MAINLINE, "4.5.0"),
        # Another variant's board
        ("nucleo_c071rb", ZEPHYR_MAINLINE, "4.5.0"),
        # Each table was made at its VERSION
        (BOARD, ZEPHYR_MAINLINE, "4.6.0"),
        (BOARD, _NCS, "3.5.0"),
        # Not in the table of the build's framework type
        ("zephyr_only", _NCS, "3.4.0"),
    ],
)
def test_lookups_read_the_devicetree_without_a_table_row(
    board_table: Callable[..., _FakeEdt],
    board: str,
    manifest: ZephyrManifest,
    version: str,
) -> None:
    board_table(manifest, version)
    assert _lookups(board) == ("rng2", ("wwdg", False), ["usart1", "usart3"])


def _every_lookup(board: str) -> tuple[object, ...]:
    return (
        get_rng_node_label(board, "st,stm32-rng"),
        get_watchdog_node_label(board),
        get_console_uart_label(board),
        dts_lookup.get_uart_controller_labels(board),
        dts_lookup.uart_node_label_map(board),
    )


@pytest.mark.parametrize(
    ("nodes", "chosen"),
    [
        # A disabled watchdog0 node, an RNG the entropy chosen names
        (
            [
                _uart("usart1"),
                _uart("lpuart1", "disabled"),
                _FakeNode(["iwdg"], [], "disabled", aliases=["watchdog0"]),
                _FakeNode(["wwdg"], [], binding_path=_WDT_BINDING),
                _rng("rng"),
            ],
            {"zephyr,entropy": "rng", "zephyr,console": "lpuart1"},
        ),
        # No alias: the first enabled watchdog; the first RNG node
        (
            [
                _uart("usart1"),
                _FakeNode(["wwdg"], [], "disabled", binding_path=_WDT_BINDING),
                _FakeNode(["iwdg"], [], binding_path=_WDT_BINDING),
                _rng("rng2", "disabled"),
                _rng("rng1"),
            ],
            {},
        ),
        # Nothing to say
        ([], {}),
    ],
)
def test_board_row_answers_every_lookup_as_the_devicetree_does(
    board_table: Callable[..., _FakeEdt],
    monkeypatch: pytest.MonkeyPatch,
    nodes: list[_FakeNode],
    chosen: dict[str, str],
) -> None:
    board_table()
    by_label = {node.labels[0]: node for node in nodes}
    edt = _FakeEdt(nodes, {name: by_label[label] for name, label in chosen.items()})
    monkeypatch.setattr(dts_lookup, "get_edt", lambda board: edt)
    variant = dts_lookup.zephyr_variant()
    table = sys.modules["esphome.components.stm32.zephyr_boards"]
    monkeypatch.setattr(table, "BOARDS", {})
    from_devicetree = _every_lookup(BOARD)
    row = {"name": "B", "variant": "STM32C5"} | dts_lookup.board_row(BOARD, variant)

    def no_devicetree(board: str) -> None:
        raise AssertionError(f"read the devicetree of {board}")

    CORE.data[KEY_ZEPHYR][KEY_BOARD_LOOKUP_CACHE] = {}
    monkeypatch.setattr(dts_lookup, "get_edt", no_devicetree)
    monkeypatch.setattr(table, "BOARDS", {BOARD: row})
    assert _every_lookup(BOARD) == from_devicetree


def test_board_row_rejects_a_watchdog0_alias_without_a_label(
    board_edt: Callable[..., _FakeEdt],
) -> None:
    node = _FakeNode([], [], aliases=["watchdog0"], path="/soc/watchdog@0")
    board_edt([node])
    variant = ZephyrVariant(
        name="STM32C5",
        manifest=ZEPHYR_MAINLINE,
        toolchain=TOOLCHAIN,
        rng_compat="st,stm32-rng",
    )
    with pytest.raises(EsphomeError, match="watchdog0 alias names /soc/watchdog@0"):
        dts_lookup.board_row(BOARD, variant)
