"""Configuration loading and validation for BlackVector."""

from pathlib import Path
from typing import Any

import yaml


class ConfigurationError(Exception):
    """Raised when BlackVector configuration is invalid or unavailable."""


class Config:
    """Load and provide access to BlackVector configuration."""

    def __init__(self, config_dir: Path | str = "config") -> None:
        self.config_dir = Path(config_dir)

        self.settings = self._load_yaml("settings.yaml")
        self.detection_rules = self._load_yaml("detection_rules.yaml")

        self._validate_settings()
        self._validate_detection_rules()

    def _load_yaml(self, filename: str) -> dict[str, Any]:
        """Load a YAML configuration file."""

        file_path = self.config_dir / filename

        if not file_path.is_file():
            raise ConfigurationError(
                f"Configuration file not found: {file_path}"
            )

        try:
            with file_path.open("r", encoding="utf-8") as file:
                data = yaml.safe_load(file)

        except yaml.YAMLError as exc:
            raise ConfigurationError(
                f"Invalid YAML in {file_path}: {exc}"
            ) from exc

        if not isinstance(data, dict):
            raise ConfigurationError(
                f"Configuration file must contain a YAML mapping: {file_path}"
            )

        return data

    def _validate_settings(self) -> None:
        """Validate required application configuration sections."""

        required_sections = [
            "application",
            "database",
            "monitoring",
            "web",
        ]

        for section in required_sections:
            if section not in self.settings:
                raise ConfigurationError(
                    f"Missing required configuration section: {section}"
                )

        database_path = self.settings["database"].get("path")

        if not isinstance(database_path, str) or not database_path.strip():
            raise ConfigurationError(
                "Database path must be a non-empty string."
            )

        web_port = self.settings["web"].get("port")

        if not isinstance(web_port, int) or isinstance(web_port, bool):
            raise ConfigurationError("Web port must be an integer.")

        if not 1 <= web_port <= 65535:
            raise ConfigurationError("Web port must be between 1 and 65535.")

    def _validate_detection_rules(self) -> None:
        """Validate detection rule configuration."""

        rules = self.detection_rules.get("rules")

        if not isinstance(rules, list):
            raise ConfigurationError(
                "Detection rules configuration must contain a rules list."
            )

        rule_ids = set()

        for rule in rules:
            if not isinstance(rule, dict):
                raise ConfigurationError(
                    "Each detection rule must be a YAML mapping."
                )

            required_fields = ["id", "name", "description", "severity", "enabled"]

            for field in required_fields:
                if field not in rule:
                    raise ConfigurationError(
                        f"Detection rule is missing required field: {field}"
                    )

            if rule["id"] in rule_ids:
                raise ConfigurationError(
                    f"Duplicate detection rule ID: {rule['id']}"
                )

            rule_ids.add(rule["id"])

            if rule["severity"] not in {
                "LOW",
                "MEDIUM",
                "HIGH",
                "CRITICAL",
            }:
                raise ConfigurationError(
                    f"Invalid severity in detection rule {rule['id']}."
                )

    def get(self, section: str, key: str | None = None) -> Any:
        """Retrieve application configuration values."""

        value = self.settings.get(section)

        if value is None:
            raise ConfigurationError(
                f"Configuration section not found: {section}"
            )

        if key is None:
            return value

        if not isinstance(value, dict) or key not in value:
            raise ConfigurationError(
                f"Configuration key not found: {section}.{key}"
            )

        return value[key]

    def get_enabled_rules(self) -> list[dict[str, Any]]:
        """Return all enabled detection rules."""

        return [
            rule
            for rule in self.detection_rules["rules"]
            if rule["enabled"] is True
        ]
