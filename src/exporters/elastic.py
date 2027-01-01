"""
Elastic Exporter — sends enrichment events to Elasticsearch via the
``_bulk`` API, authenticated with an API key (preferred over basic auth).
https://www.elastic.co/guide/en/elasticsearch/reference/current/docs-bulk.html
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from src.exporters.base import BaseExporter, ExportResult
from src.utils.security import api_text, validate_https_endpoint


class ElasticExporter(BaseExporter):
    name = "elastic"
    allowed_query_keys = {"filter_path"}

    def __init__(self, elastic_url: str, api_key: str, index: str = "threatlens-iocs",
                 verify_tls: bool = True, allowed_hosts: set[str] | None = None, **kwargs):
        try:
            parsed = urlsplit(elastic_url.rstrip("/"))
            host = (parsed.hostname or "").lower()
            port = parsed.port
        except (TypeError, ValueError):
            host, port = "", None
        if not host or not allowed_hosts or host not in {value.lower() for value in allowed_hosts} or not validate_https_endpoint(
            elastic_url.rstrip("/"), allowed_hosts, allowed_authorities={(host, port)}
        ):
            raise ValueError("Elasticsearch destination must match ELASTIC_ALLOWED_HOSTS and use a valid HTTPS URL")
        super().__init__(allowed_hosts=allowed_hosts, allowed_authorities={(host, port)}, verify_tls=verify_tls, **kwargs)
        self.elastic_url = elastic_url.rstrip("/")
        self.api_key = api_key
        self.index = index

    def _secrets(self) -> tuple[str, ...]:
        return (self.api_key,)

    def send_batch(self, events: list[dict]) -> ExportResult:
        endpoint = f"{self.elastic_url}/_bulk?filter_path=errors,items.*.status,items.*.error.type"
        headers = {
            "Authorization": f"ApiKey {self.api_key}",
            "Content-Type": "application/x-ndjson",
        }

        sent = 0
        failed = 0
        reason = ""
        for batch in self.chunk(events, self.batch_size):
            lines = []
            for event in batch:
                # "create" also works for data streams, which refuse "index".
                lines.append(json.dumps({"create": {"_index": self.index}}))
                lines.append(json.dumps(event, default=str))
            body = "\n".join(lines) + "\n"
            response = self._post(endpoint, data=body, headers=headers)
            stored, problem = self._stored(response, len(batch))
            sent += stored
            failed += len(batch) - stored
            reason = reason or problem

        return ExportResult(
            exporter=self.name,
            success=failed == 0,
            sent=sent,
            failed=failed,
            error=None if failed == 0 else f"{failed} event(s) were not stored in Elasticsearch{reason}",
        )

    @staticmethod
    def _stored(response: bytes | None, expected: int) -> tuple[int, str]:
        """How many events were stored. Elasticsearch answers 200 even if it refused all of them."""
        if response is None:
            return 0, ""
        try:
            answer = json.loads(response)
        except ValueError:
            answer = None
        if not isinstance(answer, dict) or not isinstance(answer.get("errors"), bool):
            return 0, " (unexpected answer)"
        if not answer["errors"]:
            return expected, ""
        stored, problem = 0, ""
        items = answer.get("items")
        for item in items if isinstance(items, list) else []:
            outcome = next(iter(item.values()), None) if isinstance(item, dict) else None
            outcome = outcome if isinstance(outcome, dict) else {}
            status = outcome.get("status")
            if isinstance(status, int) and 200 <= status < 300:
                stored += 1
            elif not problem:
                error = outcome.get("error")
                kind = api_text(error.get("type"), max_length=100) if isinstance(error, dict) else None
                problem = f" ({kind or f'HTTP {status}'})"
        return min(stored, expected), problem
