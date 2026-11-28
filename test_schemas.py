"""Pruebas de los esquemas Pydantic (Control 1 — validación de entradas)."""

import unittest

from pydantic import ValidationError

from schemas import NetworkEventModel, ScanCommandModel


VALID_EVENT = {
    "src_ip": "192.168.1.50",
    "dst_ip": "192.168.1.10",
    "src_port": 52341,
    "dst_port": 22,
    "protocol": "tcp",
    "length": 74,
    "timestamp": 1700000000,
    "app_protocol": "SSH",
    "category": "acceso_remoto",
    "risk": "MEDIUM",
    "tcp_flags": "SYN",
}


class NetworkEventModelTests(unittest.TestCase):
    def test_evento_valido_se_normaliza(self):
        model = NetworkEventModel.model_validate(VALID_EVENT)
        data = model.model_dump(mode="json")
        self.assertEqual(data["src_ip"], "192.168.1.50")
        self.assertEqual(data["protocol"], "TCP")
        self.assertEqual(data["dst_port"], 22)
        self.assertEqual(data["risk"], "MEDIUM")

    def test_json_valido_desde_redis(self):
        import json

        model = NetworkEventModel.model_validate_json(json.dumps(VALID_EVENT))
        self.assertEqual(model.dst_ip.compressed, "192.168.1.10")

    def test_rechaza_ip_invalida(self):
        bad = dict(VALID_EVENT, src_ip="no-es-ip")
        with self.assertRaises(ValidationError):
            NetworkEventModel.model_validate(bad)

    def test_rechaza_puerto_negativo(self):
        bad = dict(VALID_EVENT, dst_port=-1)
        with self.assertRaises(ValidationError):
            NetworkEventModel.model_validate(bad)

    def test_rechaza_puerto_fuera_de_rango(self):
        bad = dict(VALID_EVENT, dst_port=65536)
        with self.assertRaises(ValidationError):
            NetworkEventModel.model_validate(bad)

    def test_rechaza_campos_faltantes(self):
        incomplete = {k: v for k, v in VALID_EVENT.items() if k != "timestamp"}
        with self.assertRaises(ValidationError):
            NetworkEventModel.model_validate(incomplete)

    def test_rechaza_risk_desconocido(self):
        bad = dict(VALID_EVENT, risk="CRITICAL")
        with self.assertRaises(ValidationError):
            NetworkEventModel.model_validate(bad)

    def test_extras_se_ignoran(self):
        extra = dict(VALID_EVENT, campo_futuro="valor")
        model = NetworkEventModel.model_validate(extra)
        self.assertNotIn("campo_futuro", model.model_dump())


class ScanCommandModelTests(unittest.TestCase):
    VALID = {
        "scan_id": "550e8400-e29b-41d4-a716-446655440000",
        "target": "127.0.0.1",
        "ports": "22,80,443",
    }

    def test_orden_valida(self):
        model = ScanCommandModel.model_validate(self.VALID)
        self.assertEqual(str(model.scan_id), self.VALID["scan_id"])
        self.assertEqual(model.ports, "22,80,443")

    def test_rechaza_uuid_invalido(self):
        with self.assertRaises(ValidationError):
            ScanCommandModel.model_validate(dict(self.VALID, scan_id="no-uuid"))

    def test_rechaza_target_invalido(self):
        with self.assertRaises(ValidationError):
            ScanCommandModel.model_validate(dict(self.VALID, target="266.1.1.1"))

    def test_rechaza_ports_demasiado_largos(self):
        with self.assertRaises(ValidationError):
            ScanCommandModel.model_validate(dict(self.VALID, ports="1" * 5000))


if __name__ == "__main__":
    unittest.main()
