"""Tests for the api keepalive option."""

from collections.abc import Callable
from pathlib import Path

import pytest

from esphome.components.api import CONFIG_SCHEMA, FINAL_VALIDATE_SCHEMA
from esphome.components.esp32 import KEY_BOARD, KEY_VARIANT, VARIANT_ESP32
import esphome.config_validation as cv
from esphome.const import PlatformFramework
from esphome.core import CORE
from tests.component_tests.helpers import get_define_value
from tests.component_tests.types import SetCoreConfigCallable

ESP32_PLATFORM_DATA = {KEY_BOARD: "esp32dev", KEY_VARIANT: VARIANT_ESP32}


@pytest.mark.parametrize(
    ("config_file", "advertised", "timeout_ms"),
    [
        ("bare.yaml", False, "60000"),
        ("defaults.yaml", False, "60000"),
        ("keepalive.yaml", True, "300000"),
    ],
)
def test_keepalive_defines(
    generate_main: Callable[[str | Path], str],
    component_config_path: Callable[[str], Path],
    config_file: str,
    advertised: bool,
    timeout_ms: str,
) -> None:
    """The interval is always emitted; only a non default one enables the HelloResponse field."""
    generate_main(component_config_path(config_file))

    assert get_define_value("API_KEEPALIVE_TIMEOUT_MS") == timeout_ms
    defines = {define.name for define in CORE.defines}
    assert ("USE_API_KEEPALIVE_INTERVAL" in defines) is advertised


@pytest.mark.parametrize("keepalive", ["60s", "5min", "1h"])
def test_keepalive_bounds_accepted(
    set_core_config: SetCoreConfigCallable, keepalive: str
) -> None:
    """The bounds themselves and values in between are valid."""
    set_core_config(PlatformFramework.ESP32_IDF, platform_data=ESP32_PLATFORM_DATA)
    CONFIG_SCHEMA({"keepalive": keepalive})


@pytest.mark.parametrize(
    ("keepalive", "match"),
    [
        ("59s", "at least"),
        ("61min", "at most"),
        ("90500ms", "Maximum precision is seconds"),
    ],
)
def test_keepalive_invalid_rejected(
    set_core_config: SetCoreConfigCallable, keepalive: str, match: str
) -> None:
    """Out of range values and sub-second precision are rejected."""
    set_core_config(PlatformFramework.ESP32_IDF, platform_data=ESP32_PLATFORM_DATA)
    with pytest.raises(cv.Invalid, match=match):
        CONFIG_SCHEMA({"keepalive": keepalive})


@pytest.mark.parametrize(
    ("config_file", "enabled"),
    [("bare.yaml", False), ("keepalive_tcp_ack.yaml", True)],
)
def test_keepalive_tcp_ack_is_opt_in(
    generate_main: Callable[[str | Path], str],
    component_config_path: Callable[[str], Path],
    config_file: str,
    enabled: bool,
) -> None:
    """Only the option makes TCP ACKs count as client traffic."""
    generate_main(component_config_path(config_file))

    assert ("-DUSE_API_KEEPALIVE_TCP_ACK" in CORE.build_flags) is enabled


@pytest.mark.parametrize(
    ("platform_framework", "platform_data", "fast_select"),
    [
        pytest.param(
            PlatformFramework.ESP32_IDF, ESP32_PLATFORM_DATA, False, id="lwip_tcp"
        ),
        pytest.param(PlatformFramework.BK72XX_ARDUINO, None, True, id="not_esp32"),
    ],
)
def test_keepalive_tcp_ack_rejected_where_acks_are_not_seen(
    set_core_config: SetCoreConfigCallable,
    monkeypatch: pytest.MonkeyPatch,
    platform_framework: PlatformFramework,
    platform_data: dict[str, str] | None,
    fast_select: bool,
) -> None:
    """The option would silently do nothing there, so it is an error; without it the config is valid."""
    set_core_config(platform_framework, platform_data=platform_data)
    monkeypatch.setattr(
        "esphome.components.socket.fast_select_enabled", lambda: fast_select
    )

    FINAL_VALIDATE_SCHEMA(CONFIG_SCHEMA({}))
    config = CONFIG_SCHEMA({"keepalive_tcp_ack": True})
    with pytest.raises(cv.Invalid, match="keepalive_tcp_ack needs an ESP32"):
        FINAL_VALIDATE_SCHEMA(config)
