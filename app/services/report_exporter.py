"""Safe CSV (formula-injection protected) and JSON report exporters."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any

from app.services.sanitizer import sanitize_csv_cell


def _serialize_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat() + "Z"
    if isinstance(value, (dict, list)):
        return json.dumps(value, default=str)
    return value


def export_records_as_csv(records: list[dict[str, Any]], columns: list[str]) -> str:
    """Export rows to CSV while protecting spreadsheet users against formula injection."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(columns)
    for row in records:
        writer.writerow([sanitize_csv_cell(_serialize_value(row.get(col, ""))) for col in columns])
    return buf.getvalue()


def export_records_as_json(
    records: list[dict[str, Any]],
    report_type: str,
    filters: dict[str, Any] | None = None,
) -> str:
    """Export rows to a structured JSON report envelope."""
    def _default(obj: Any) -> Any:
        if isinstance(obj, datetime):
            return obj.isoformat() + "Z"
        return str(obj)

    payload = {
        "system": "SentinelAI SOC",
        "report_type": report_type,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "total_records": len(records),
        "filters": filters or {},
        "data": records,
    }
    return json.dumps(payload, indent=2, default=_default)
