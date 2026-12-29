"""Normalized network telemetry shared by training, replay and inference."""

import csv
from datetime import timezone
from io import StringIO
from ipaddress import ip_address
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, field_validator


class Flow(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    id: str = Field(pattern=r"^[a-zA-Z0-9._:-]{1,96}$")
    timestamp: AwareDatetime
    src_ip: str
    dst_ip: str
    dst_port: int = Field(ge=0, le=65535)
    protocol: Literal["TCP", "UDP", "ICMP"]
    duration: float = Field(ge=0, le=1e9)
    packets: int = Field(ge=1, le=2**63 - 1)
    bytes: int = Field(ge=0, le=2**63 - 1)

    @field_validator("timestamp")
    @classmethod
    def utc(cls, value):
        return value.astimezone(timezone.utc)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def address(cls, value):
        if "%" in value:
            raise ValueError("Scoped addresses are unsupported")
        return str(ip_address(value))

    @field_validator("protocol", mode="before")
    @classmethod
    def normalize(cls, value):
        return value.upper() if isinstance(value, str) else value

    @field_validator("packets", "bytes", "duration", "dst_port", mode="before")
    @classmethod
    def numeric(cls, value):
        if isinstance(value, bool):
            raise ValueError("Expected a number")
        return value


def validate_csv(text: str) -> tuple[list[Flow], dict]:
    reader = csv.DictReader(StringIO(text.removeprefix("\ufeff")), strict=True)
    seen = {}
    errors = []
    invalid = duplicates = 0
    try:
        columns = reader.fieldnames or []
        expected = Flow.model_fields
        if set(columns) != set(expected) or len(columns) != len(expected):
            raise ValueError("Expected columns: " + ", ".join(expected))
        for row in reader:
            try:
                flow = Flow.model_validate(row)
                if flow.id not in seen:
                    seen[flow.id] = flow
                elif seen[flow.id] == flow:
                    duplicates += 1
                else:
                    raise ValueError("Conflicting event ID")
            except ValueError as exc:
                invalid += 1
                if len(errors) < 25:
                    message = str(exc) if not isinstance(exc, ValidationError) else ", ".join(
                        f"{err['loc'][0]}: {err['type']}" for err in exc.errors(include_input=False)
                    )
                    errors.append({"row": reader.line_num, "error": message})
    except csv.Error as exc:
        raise ValueError(f"Malformed CSV near line {reader.line_num}") from exc

    return list(seen.values()), {
        "total": len(seen) + invalid + duplicates,
        "valid": len(seen),
        "invalid": invalid,
        "duplicates": duplicates,
        "errors": errors,
    }
