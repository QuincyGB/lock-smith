"""AgentCash compatibility: real 200 output schemas (schema-only)."""
from fastapi.testclient import TestClient

import app.main as main
from app.openapi_examples import OUTPUT_SCHEMAS


def test_paid_ops_carry_bazaar_output_schema_and_no_servers():
    with TestClient(main.app) as client:
        doc = client.get("/openapi.json").json()
    # Origin-relative: a fixed canonical servers[] would make the PC
    # host advertise the Railway origin.
    assert "servers" not in doc
    paid = {
        path for path, methods in doc["paths"].items()
        for op in methods.values() if isinstance(op, dict) and "x-payment-info" in op
    }
    assert paid == set(OUTPUT_SCHEMAS)
    for path, expected in OUTPUT_SCHEMAS.items():
        schema = doc["paths"][path]["post"]["responses"]["200"]["content"]["application/json"]["schema"]
        assert schema == expected
        assert schema.get("type") == "object" and schema.get("properties")


