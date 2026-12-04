"""Test profile loading, JSON-Schema validation, and BOM overrides."""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from app import config
from app.util import read_json, sha256_file


class ProfileValidationError(ValueError):
    """Raised when a profile fails YAML parsing or JSON-Schema validation."""


def _load_schema() -> dict[str, Any]:
    schema_path = config.schemas_dir() / "profile.schema.json"
    schema = read_json(schema_path)
    if not isinstance(schema, dict):
        raise ProfileValidationError(f"Missing or invalid profile schema: {schema_path}")
    return schema


def validate_profile(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ProfileValidationError("Profile must be a YAML mapping/object")
    schema = _load_schema()
    try:
        jsonschema.validate(instance=data, schema=schema)
    except jsonschema.ValidationError as exc:
        loc = ".".join(str(p) for p in exc.absolute_path) or "<root>"
        raise ProfileValidationError(f"Profile schema error at {loc}: {exc.message}") from exc
    return data


def resolve_profile_path(name_or_path: str | Path) -> Path:
    p = Path(name_or_path)
    if p.is_file():
        return p
    pdir = config.profiles_dir()
    for candidate in (pdir / f"{name_or_path}.yaml", pdir / f"{name_or_path}.yml", pdir / str(name_or_path)):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"Profile not found: {name_or_path}")


def load_profile(name_or_path: str | Path) -> tuple[dict[str, Any], Path, str]:
    path = resolve_profile_path(name_or_path)
    raw = path.read_text(encoding="utf-8")
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ProfileValidationError(f"Invalid YAML in {path}: {exc}") from exc
    validate_profile(data)
    return data, path, sha256_file(path)


def list_profiles() -> list[dict[str, Any]]:
    pdir = config.profiles_dir()
    out: list[dict[str, Any]] = []
    if not pdir.is_dir():
        return out
    for path in sorted(pdir.glob("*.yaml")):
        try:
            data, _, digest = load_profile(path)
            out.append({
                "name": data["name"],
                "description": data["description"],
                "path": str(path),
                "sha256": digest,
                "mandatory_count": len(data["tests"]["mandatory"]),
                "optional_count": len(data["tests"]["optional"]),
            })
        except Exception as exc:
            out.append({
                "name": path.stem,
                "description": f"INVALID: {exc}",
                "path": str(path),
                "sha256": "",
                "error": str(exc),
            })
    return out


def apply_bom_overrides(profile: dict[str, Any], overrides: dict[str, Any] | None) -> dict[str, Any]:
    """Return a validated copy of profile with BOM expected_hardware or threshold overrides."""
    merged = copy.deepcopy(profile)
    if not overrides:
        return merged
    for section in ("expected_hardware", "acceptance_thresholds", "safety_policies"):
        if isinstance(overrides.get(section), dict):
            merged.setdefault(section, {}).update(overrides[section])
    if isinstance(overrides.get("parameters"), dict):
        merged.setdefault("tests", {}).setdefault("parameters", {}).update(overrides["parameters"])
    return validate_profile(merged)


def dump_profile_yaml(profile: dict[str, Any], path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(profile, sort_keys=False), encoding="utf-8")

