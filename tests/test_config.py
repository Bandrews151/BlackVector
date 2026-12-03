
"""Tests for BlackVector configuration loading and validation."""

from pathlib import Path

import pytest
import yaml

from blackvector.config import Config, ConfigurationError


@pytest.fixture
def config_dir(tmp_path: Path) -> Path:
    """Create temporary configuration files for testing."""

    config_path = tmp_path / "config"
    config_path.mkdir()

    settings = {
        "application": {
            "name": "BlackVector",
            "version": "0.1.0",
            "log_level": "INFO",
        },
        "database": {"path": "data/blackvector.db"},
        "monitoring": {},
        "web": {"host": "127.0.0.1", "port": 5000},
    }

    rules = {
        "rules": [
            {
                "id": "BV-001",
                "name": "Test Rule",
                "description": "A test detection rule.",
                "severity": "HIGH",
                "enabled": True,
            }
        ]
    }

    (config_path / "settings.yaml").write_text(
        yaml.safe_dump(settings), encoding="utf-8"
    )
    (config_path / "detection_rules.yaml").write_text(
        yaml.safe_dump(rules), encoding="utf-8"
    )

    return config_path


def test_configuration_loads_successfully(config_dir: Path) -> None:
    """Verify valid configuration files load successfully."""

    config = Config(config_dir)

    assert config.get("application", "name") == "BlackVector"
    assert len(config.get_enabled_rules()) == 1


def test_missing_configuration_file(tmp_path: Path) -> None:
    """Verify missing configuration files raise an error."""

    with pytest.raises(ConfigurationError, match="not found"):
        Config(tmp_path)


def test_invalid_yaml(config_dir: Path) -> None:
    """Verify malformed YAML raises an error."""

    (config_dir / "settings.yaml").write_text(
        "application: [invalid yaml structure",
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError, match="Invalid YAML"):
        Config(config_dir)


def test_missing_required_section(config_dir: Path) -> None:
    """Verify missing settings sections raise an error."""

    settings = {"application": {"name": "BlackVector"}}

    (config_dir / "settings.yaml").write_text(
        yaml.safe_dump(settings),
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError, match="Missing required"):
        Config(config_dir)


def test_duplicate_detection_rule_ids(config_dir: Path) -> None:
    """Verify duplicate detection rule IDs are rejected."""

    rules = {
        "rules": [
            {
                "id": "BV-001",
                "name": "Rule One",
                "description": "First rule.",
                "severity": "HIGH",
                "enabled": True,
            },
            {
                "id": "BV-001",
                "name": "Rule Two",
                "description": "Second rule.",
                "severity": "LOW",
                "enabled": True,
            },
        ]
    }

    (config_dir / "detection_rules.yaml").write_text(
        yaml.safe_dump(rules), encoding="utf-8"
    )

    with pytest.raises(ConfigurationError, match="Duplicate detection rule ID"):
        Config(config_dir)


def test_invalid_detection_rule_severity(config_dir: Path) -> None:
    """Verify invalid severity values are rejected."""

    rules = {
        "rules": [
            {
                "id": "BV-001",
                "name": "Test Rule",
                "description": "A test rule.",
                "severity": "EXTREME",
                "enabled": True,
            }
        ]
    }

    (config_dir / "detection_rules.yaml").write_text(
        yaml.safe_dump(rules), encoding="utf-8"
    )

    with pytest.raises(ConfigurationError, match="Invalid severity"):
        Config(config_dir)
