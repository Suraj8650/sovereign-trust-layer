"""Low-cardinality Prometheus metrics shared by gateway and control plane."""
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Histogram, generate_latest

REGISTRY = CollectorRegistry(auto_describe=True)

HTTP_REQUESTS = Counter(
    "stl_http_requests_total",
    "HTTP requests served by Sovereign Trust services.",
    ["service", "method", "route", "status"],
    registry=REGISTRY,
)
HTTP_DURATION = Histogram(
    "stl_http_request_duration_seconds",
    "HTTP request duration in seconds.",
    ["service", "method", "route"],
    registry=REGISTRY,
)
ACTION_EXECUTIONS = Counter(
    "stl_action_executions_total",
    "Gateway action execution outcomes.",
    ["outcome"],
    registry=REGISTRY,
)
USAGE_METERING_FAILURES = Counter(
    "stl_usage_metering_failures_total",
    "Gateway action executions blocked by usage metering failures.",
    registry=REGISTRY,
)
AUDIT_VERIFICATIONS = Counter(
    "stl_audit_chain_verifications_total",
    "Audit chain verification outcomes.",
    ["outcome"],
    registry=REGISTRY,
)
USAGE_RESERVATIONS = Counter(
    "stl_usage_reservations_total",
    "Customer usage reservation outcomes.",
    ["metric", "outcome"],
    registry=REGISTRY,
)
BILLING_WEBHOOKS = Counter(
    "stl_billing_webhooks_total",
    "Stripe webhook processing outcomes.",
    ["outcome"],
    registry=REGISTRY,
)
SUPPORT_READS = Counter(
    "stl_support_reads_total",
    "Successful customer-approved support read operations.",
    ["scope"],
    registry=REGISTRY,
)


def observe_request(service, request, response, elapsed_seconds):
    route = request.scope.get("route")
    route_name = getattr(route, "path", "unmatched")
    method = request.method
    status = str(response.status_code)
    HTTP_REQUESTS.labels(service, method, route_name, status).inc()
    HTTP_DURATION.labels(service, method, route_name).observe(elapsed_seconds)


def metrics_payload():
    return generate_latest(REGISTRY)
