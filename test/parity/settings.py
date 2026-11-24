"""
Prints the environment variables dexus-vault's settings models accept, as
JSON on stdout. Runs inside a dexus-vault image:

    docker run -i --rm --entrypoint python IMAGE - < test/parity/settings.py
"""

import json
import typing

import annotated_types
from pydantic import AliasChoices
from pydantic_core import PydanticUndefined

from dexus_vault import config

MODELS = ["GeneralConfig", "MetricsConfig", "DexConfig", "VaultConfig", "SsmConfig"]


def literal_values(annotation):
    """Allowed values of a Literal, also inside Annotated or Optional."""
    if typing.get_origin(annotation) is typing.Literal:
        return [str(v) for v in typing.get_args(annotation)]
    for arg in typing.get_args(annotation):
        found = literal_values(arg)
        if found:
            return found
    return None


def constraints(field):
    out = {}
    metadata = list(field.metadata)
    # constraints of Annotated aliases (e.g. LogLevel) live on the type
    for arg in typing.get_args(field.annotation)[1:]:
        metadata.append(arg)
    for item in metadata:
        if isinstance(item, annotated_types.Ge):
            out["ge"] = float(item.ge)
        elif isinstance(item, annotated_types.Gt):
            out["gt"] = float(item.gt)
    return out


def default(field):
    if field.default is PydanticUndefined:
        return None
    value = field.default
    if hasattr(value, "get_secret_value"):
        value = value.get_secret_value()
    if value is None or value == []:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(float(value))
    return str(value)


settings = []
for model_name in MODELS:
    model = getattr(config, model_name)
    case_sensitive = model.model_config.get("case_sensitive", False)
    prefix = model.model_config.get("env_prefix", "")
    for field_name, field in model.model_fields.items():
        alias = field.validation_alias
        if isinstance(alias, AliasChoices):
            names = [c for c in alias.choices if isinstance(c, str)]
        elif isinstance(alias, str):
            names = [alias]
        else:
            names = [prefix + field_name]
        settings.append(
            {
                "model": model_name,
                "field": field_name,
                "names": [n if case_sensitive else n.upper() for n in names],
                "required": field.is_required(),
                "default": default(field),
                "choices": literal_values(field.annotation),
                **constraints(field),
            }
        )
print(json.dumps(settings, indent=1))
