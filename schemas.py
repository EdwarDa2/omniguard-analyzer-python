"""Esquemas de validación estricta con Pydantic v2 (Control 1).

Todos los mensajes que entran al analizador (eventos de red desde Redis y
órdenes de escaneo) se validan aquí antes de llegar al detector, a PostgreSQL
o al worker de escaneo. Un payload corrupto se descarta sin detener el worker.
"""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator


class NetworkEventModel(BaseModel):
    """Evento publicado por el sensor C++ en el canal `network_events`."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(min_length=2, max_length=10)
    length: int = Field(ge=0, le=65535)
    timestamp: int = Field(ge=0)

    app_protocol: str | None = Field(default=None, max_length=100)
    category: str | None = Field(default=None, max_length=100)
    risk: Literal["LOW", "MEDIUM", "HIGH"] | None = None
    risk_reason: str | None = Field(default=None, max_length=500)
    tcp_flags: str | None = Field(default=None, max_length=30)
    icmp_type: int | None = Field(default=None, ge=0, le=255)
    product_version: str | None = Field(default=None, max_length=100)
    cpe_name: str | None = Field(default=None, max_length=500)

    @field_validator("protocol")
    @classmethod
    def _protocol_upper(cls, value: str) -> str:
        return value.upper()


class ScanCommandModel(BaseModel):
    """Orden de escaneo recibida por Redis Pub/Sub."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    scan_id: UUID
    target: IPvAnyAddress
    ports: str = Field(default="1-1024", min_length=1, max_length=4096)
