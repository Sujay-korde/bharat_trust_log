"""Export strict JSON Schema Draft 2020-12 files directly from Pydantic v2 models.

Guarantees zero drift between runtime models and published schemas (`ADR-10`).
Asserts ``additionalProperties: false`` on every object schema definition.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Final

from packages.btl_common.constants import JSON_SCHEMA_DRAFT
from packages.btl_contracts.events import (
    EVENT_DATA_MODELS,
    CloudEventEnvelope,
    StrictContractModel,
)

DEFAULT_SCHEMAS_DIR: Final[Path] = Path(__file__).resolve().parent.parent / "schemas"


def _assert_no_additional_properties(node: Any, path: str = "$") -> None:
    """Recursively assert every object schema forbids additionalProperties."""
    if isinstance(node, dict):
        is_object = node.get("type") == "object" or "properties" in node
        if is_object and node.get("additionalProperties") is not False:
            raise AssertionError(
                f"Object schema at {path} missing additionalProperties: false."
            )
        for key, value in node.items():
            if key == "properties":
                # Property value schemas are validated individually, not the map itself.
                if isinstance(value, dict):
                    for prop_name, prop_schema in value.items():
                        _assert_no_additional_properties(
                            prop_schema,
                            f"{path}.properties.{prop_name}",
                        )
            elif key == "$defs":
                if isinstance(value, dict):
                    for def_name, def_schema in value.items():
                        _assert_no_additional_properties(def_schema, f"{path}.$defs.{def_name}")
            elif key in ("anyOf", "oneOf", "allOf", "prefixItems"):
                if isinstance(value, list):
                    for idx, item in enumerate(value):
                        _assert_no_additional_properties(item, f"{path}.{key}[{idx}]")
            elif key == "items":
                _assert_no_additional_properties(value, f"{path}.items")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_additional_properties(item, f"{path}[{idx}]")


def build_model_schema(model: type[StrictContractModel], schema_id: str) -> dict[str, Any]:
    """Generate and audit a Draft 2020-12 JSON Schema dict from a Pydantic v2 model."""
    schema: dict[str, Any] = model.model_json_schema()
    schema["$schema"] = JSON_SCHEMA_DRAFT
    schema["$id"] = schema_id
    _assert_no_additional_properties(schema)
    return schema


def build_envelope_schema() -> dict[str, Any]:
    """Build strict CloudEventEnvelope Draft 2020-12 schema with type-to-data binding."""
    base = build_model_schema(
        CloudEventEnvelope,
        "https://bharat-trust-log.example/schemas/cloudevent-envelope.schema.json",
    )
    # Add explicit allOf if/then binding so standalone JSON Schema validators enforce
    # the exact match between `type` and `data` (not just union membership).
    defs: dict[str, Any] = base.setdefault("$defs", {})
    bindings: list[dict[str, Any]] = []
    for event_type, data_model in sorted(EVENT_DATA_MODELS.items()):
        data_def_name = data_model.__name__
        if data_def_name not in defs:
            raise AssertionError(f"Expected $defs/{data_def_name} in envelope schema.")
        bindings.append(
            {
                "if": {"properties": {"type": {"const": event_type}}, "required": ["type"]},
                "then": {"properties": {"data": {"$ref": f"#/$defs/{data_def_name}"}}},
            }
        )
    base["allOf"] = bindings
    _assert_no_additional_properties(base)
    return base


def export_all_schemas(output_dir: Path = DEFAULT_SCHEMAS_DIR) -> list[Path]:
    """Export envelope schema + all 24 canonical event data schemas."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    envelope_path = output_dir / "cloudevent-envelope.schema.json"
    envelope_schema = build_envelope_schema()
    envelope_path.write_text(
        json.dumps(envelope_schema, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    written.append(envelope_path)

    for event_type, data_model in sorted(EVENT_DATA_MODELS.items()):
        schema_id = f"https://bharat-trust-log.example/schemas/{event_type}.schema.json"
        schema = build_model_schema(data_model, schema_id)
        out_path = output_dir / f"{event_type}.schema.json"
        out_path.write_text(
            json.dumps(schema, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        written.append(out_path)

    return written


def main() -> None:
    paths = export_all_schemas()
    print(f"Exported {len(paths)} Draft 2020-12 schemas to {DEFAULT_SCHEMAS_DIR}")


if __name__ == "__main__":
    main()
