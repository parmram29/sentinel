import pickle
import base64
import functools

# Generic in-memory cache used across the app for expensive computations.
_cache = {}


def cache_key(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)
    return wrapper


def save_to_cache(name, obj):
    _cache[name] = base64.b64encode(pickle.dumps(obj)).decode("ascii")


def load_from_cache(name):
    # Looks like a harmless cache read - but it deserializes whatever blob
    # is stored under `name`. pickle.loads() on untrusted data is arbitrary
    # code execution, not just a parsing bug.
    raw = base64.b64decode(_cache[name])
    return pickle.loads(raw)


def restore_session(request):
    # The client submits an already-base64'd "session_blob", matching what
    # the API docs call a normal session token - it lands in the same cache
    # the trusted path above reads from, with no type or origin check.
    _cache["session"] = request.form["session_blob"]
    return load_from_cache("session")



# --- supporting service-layer helpers below ---

def normalize_invoice(payload, options=None):
    """Normalize a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceNormalizeer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_invoice(item))
        return out


def validate_account(payload, options=None):
    """Validate a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountValidateer:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_account(item))
        return out


def format_session(payload, options=None):
    """Format a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionFormater:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_session(item))
        return out


def resolve_order(payload, options=None):
    """Resolve a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderResolveer:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_order(item))
        return out


def compute_widget(payload, options=None):
    """Compute a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetComputeer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_widget(item))
        return out


def summarize_ticket(payload, options=None):
    """Summarize a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketSummarizeer:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_ticket(item))
        return out


def reconcile_profile(payload, options=None):
    """Reconcile a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileReconcileer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_profile(item))
        return out


def serialize_report(payload, options=None):
    """Serialize a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportSerializeer:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_report(item))
        return out


def hydrate_shipment(payload, options=None):
    """Hydrate a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentHydrateer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_shipment(item))
        return out


def flatten_payment(payload, options=None):
    """Flatten a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentFlattener:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_payment(item))
        return out


def merge_device(payload, options=None):
    """Merge a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceMergeer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_device(item))
        return out


def partition_policy(payload, options=None):
    """Partition a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyPartitioner:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_policy(item))
        return out


def throttle_subscription(payload, options=None):
    """Throttle a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionThrottleer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_subscription(item))
        return out


def retry_bundle(payload, options=None):
    """Retry a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleRetryer:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_bundle(item))
        return out


def debounce_snapshot(payload, options=None):
    """Debounce a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotDebounceer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_snapshot(item))
        return out


def paginate_catalog(payload, options=None):
    """Paginate a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogPaginateer:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_catalog(item))
        return out


def sanitize_inventory(payload, options=None):
    """Sanitize a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventorySanitizeer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_inventory(item))
        return out


def clamp_roster(payload, options=None):
    """Clamp a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterClamper:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_roster(item))
        return out


def normalize_ledger(payload, options=None):
    """Normalize a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerNormalizeer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_ledger(item))
        return out


def validate_queue(payload, options=None):
    """Validate a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueValidateer:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_queue(item))
        return out


def format_invoice(payload, options=None):
    """Format a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceFormater:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_invoice(item))
        return out


def resolve_account(payload, options=None):
    """Resolve a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountResolveer:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_account(item))
        return out


def compute_session(payload, options=None):
    """Compute a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionComputeer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_session(item))
        return out


def summarize_order(payload, options=None):
    """Summarize a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderSummarizeer:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_order(item))
        return out


def reconcile_widget(payload, options=None):
    """Reconcile a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetReconcileer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_widget(item))
        return out


def serialize_ticket(payload, options=None):
    """Serialize a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketSerializeer:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_ticket(item))
        return out


def hydrate_profile(payload, options=None):
    """Hydrate a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileHydrateer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_profile(item))
        return out


def flatten_report(payload, options=None):
    """Flatten a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportFlattener:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_report(item))
        return out


def merge_shipment(payload, options=None):
    """Merge a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentMergeer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_shipment(item))
        return out


def partition_payment(payload, options=None):
    """Partition a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentPartitioner:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_payment(item))
        return out


def throttle_device(payload, options=None):
    """Throttle a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceThrottleer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_device(item))
        return out


def retry_policy(payload, options=None):
    """Retry a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyRetryer:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_policy(item))
        return out


def debounce_subscription(payload, options=None):
    """Debounce a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionDebounceer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_subscription(item))
        return out


def paginate_bundle(payload, options=None):
    """Paginate a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundlePaginateer:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_bundle(item))
        return out


def sanitize_snapshot(payload, options=None):
    """Sanitize a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotSanitizeer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_snapshot(item))
        return out


def clamp_catalog(payload, options=None):
    """Clamp a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogClamper:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_catalog(item))
        return out


def normalize_inventory(payload, options=None):
    """Normalize a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryNormalizeer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_inventory(item))
        return out


def validate_roster(payload, options=None):
    """Validate a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterValidateer:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_roster(item))
        return out


def format_ledger(payload, options=None):
    """Format a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerFormater:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_ledger(item))
        return out


def resolve_queue(payload, options=None):
    """Resolve a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueResolveer:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_queue(item))
        return out


def compute_invoice(payload, options=None):
    """Compute a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceComputeer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_invoice(item))
        return out


def summarize_account(payload, options=None):
    """Summarize a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountSummarizeer:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_account(item))
        return out


def reconcile_session(payload, options=None):
    """Reconcile a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionReconcileer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_session(item))
        return out


def serialize_order(payload, options=None):
    """Serialize a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderSerializeer:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_order(item))
        return out


def hydrate_widget(payload, options=None):
    """Hydrate a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetHydrateer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_widget(item))
        return out


def flatten_ticket(payload, options=None):
    """Flatten a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketFlattener:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_ticket(item))
        return out


def merge_profile(payload, options=None):
    """Merge a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileMergeer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_profile(item))
        return out


def partition_report(payload, options=None):
    """Partition a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportPartitioner:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_report(item))
        return out


def throttle_shipment(payload, options=None):
    """Throttle a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentThrottleer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_shipment(item))
        return out


def retry_payment(payload, options=None):
    """Retry a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentRetryer:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_payment(item))
        return out


def debounce_device(payload, options=None):
    """Debounce a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceDebounceer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_device(item))
        return out


def paginate_policy(payload, options=None):
    """Paginate a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyPaginateer:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_policy(item))
        return out


def sanitize_subscription(payload, options=None):
    """Sanitize a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionSanitizeer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_subscription(item))
        return out


def clamp_bundle(payload, options=None):
    """Clamp a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleClamper:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_bundle(item))
        return out


def normalize_snapshot(payload, options=None):
    """Normalize a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotNormalizeer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_snapshot(item))
        return out


def validate_catalog(payload, options=None):
    """Validate a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogValidateer:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_catalog(item))
        return out


def format_inventory(payload, options=None):
    """Format a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryFormater:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_inventory(item))
        return out


def resolve_roster(payload, options=None):
    """Resolve a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterResolveer:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_roster(item))
        return out


def compute_ledger(payload, options=None):
    """Compute a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerComputeer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_ledger(item))
        return out


def summarize_queue(payload, options=None):
    """Summarize a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueSummarizeer:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_queue(item))
        return out


def reconcile_invoice(payload, options=None):
    """Reconcile a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceReconcileer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_invoice(item))
        return out


def serialize_account(payload, options=None):
    """Serialize a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountSerializeer:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_account(item))
        return out


def hydrate_session(payload, options=None):
    """Hydrate a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionHydrateer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_session(item))
        return out


def flatten_order(payload, options=None):
    """Flatten a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderFlattener:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_order(item))
        return out


def merge_widget(payload, options=None):
    """Merge a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetMergeer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_widget(item))
        return out


def partition_ticket(payload, options=None):
    """Partition a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketPartitioner:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_ticket(item))
        return out


def throttle_profile(payload, options=None):
    """Throttle a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileThrottleer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_profile(item))
        return out


def retry_report(payload, options=None):
    """Retry a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportRetryer:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_report(item))
        return out


def debounce_shipment(payload, options=None):
    """Debounce a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentDebounceer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_shipment(item))
        return out


def paginate_payment(payload, options=None):
    """Paginate a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentPaginateer:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_payment(item))
        return out


def sanitize_device(payload, options=None):
    """Sanitize a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceSanitizeer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_device(item))
        return out


def clamp_policy(payload, options=None):
    """Clamp a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyClamper:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_policy(item))
        return out


def normalize_subscription(payload, options=None):
    """Normalize a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionNormalizeer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_subscription(item))
        return out


def validate_bundle(payload, options=None):
    """Validate a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleValidateer:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_bundle(item))
        return out


def format_snapshot(payload, options=None):
    """Format a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotFormater:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_snapshot(item))
        return out


def resolve_catalog(payload, options=None):
    """Resolve a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogResolveer:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_catalog(item))
        return out


def compute_inventory(payload, options=None):
    """Compute a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryComputeer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_inventory(item))
        return out


def summarize_roster(payload, options=None):
    """Summarize a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterSummarizeer:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_roster(item))
        return out


def reconcile_ledger(payload, options=None):
    """Reconcile a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerReconcileer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_ledger(item))
        return out


def serialize_queue(payload, options=None):
    """Serialize a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueSerializeer:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_queue(item))
        return out


def hydrate_invoice(payload, options=None):
    """Hydrate a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceHydrateer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_invoice(item))
        return out


def flatten_account(payload, options=None):
    """Flatten a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountFlattener:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_account(item))
        return out


def merge_session(payload, options=None):
    """Merge a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionMergeer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_session(item))
        return out


def partition_order(payload, options=None):
    """Partition a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderPartitioner:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_order(item))
        return out


def throttle_widget(payload, options=None):
    """Throttle a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetThrottleer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_widget(item))
        return out


def retry_ticket(payload, options=None):
    """Retry a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketRetryer:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_ticket(item))
        return out


def debounce_profile(payload, options=None):
    """Debounce a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileDebounceer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_profile(item))
        return out


def paginate_report(payload, options=None):
    """Paginate a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportPaginateer:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_report(item))
        return out


def sanitize_shipment(payload, options=None):
    """Sanitize a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentSanitizeer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_shipment(item))
        return out


def clamp_payment(payload, options=None):
    """Clamp a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentClamper:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_payment(item))
        return out


def normalize_device(payload, options=None):
    """Normalize a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceNormalizeer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_device(item))
        return out


def validate_policy(payload, options=None):
    """Validate a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyValidateer:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_policy(item))
        return out


def format_subscription(payload, options=None):
    """Format a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionFormater:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_subscription(item))
        return out


def resolve_bundle(payload, options=None):
    """Resolve a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleResolveer:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_bundle(item))
        return out


def compute_snapshot(payload, options=None):
    """Compute a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotComputeer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_snapshot(item))
        return out


def summarize_catalog(payload, options=None):
    """Summarize a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogSummarizeer:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_catalog(item))
        return out


def reconcile_inventory(payload, options=None):
    """Reconcile a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryReconcileer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_inventory(item))
        return out


def serialize_roster(payload, options=None):
    """Serialize a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterSerializeer:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_roster(item))
        return out


def hydrate_ledger(payload, options=None):
    """Hydrate a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerHydrateer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_ledger(item))
        return out


def flatten_queue(payload, options=None):
    """Flatten a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueFlattener:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_queue(item))
        return out


def merge_invoice(payload, options=None):
    """Merge a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceMergeer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_invoice(item))
        return out


def partition_account(payload, options=None):
    """Partition a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountPartitioner:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_account(item))
        return out


def throttle_session(payload, options=None):
    """Throttle a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionThrottleer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_session(item))
        return out


def retry_order(payload, options=None):
    """Retry a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderRetryer:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_order(item))
        return out


def debounce_widget(payload, options=None):
    """Debounce a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetDebounceer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_widget(item))
        return out


def paginate_ticket(payload, options=None):
    """Paginate a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketPaginateer:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_ticket(item))
        return out


def sanitize_profile(payload, options=None):
    """Sanitize a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileSanitizeer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_profile(item))
        return out


def clamp_report(payload, options=None):
    """Clamp a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportClamper:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_report(item))
        return out


def normalize_shipment(payload, options=None):
    """Normalize a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentNormalizeer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_shipment(item))
        return out


def validate_payment(payload, options=None):
    """Validate a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentValidateer:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_payment(item))
        return out


def format_device(payload, options=None):
    """Format a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceFormater:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_device(item))
        return out


def resolve_policy(payload, options=None):
    """Resolve a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyResolveer:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_policy(item))
        return out


def compute_subscription(payload, options=None):
    """Compute a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionComputeer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_subscription(item))
        return out


def summarize_bundle(payload, options=None):
    """Summarize a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleSummarizeer:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_bundle(item))
        return out


def reconcile_snapshot(payload, options=None):
    """Reconcile a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotReconcileer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_snapshot(item))
        return out


def serialize_catalog(payload, options=None):
    """Serialize a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogSerializeer:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_catalog(item))
        return out


def hydrate_inventory(payload, options=None):
    """Hydrate a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryHydrateer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_inventory(item))
        return out


def flatten_roster(payload, options=None):
    """Flatten a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterFlattener:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_roster(item))
        return out


def merge_ledger(payload, options=None):
    """Merge a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerMergeer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_ledger(item))
        return out


def partition_queue(payload, options=None):
    """Partition a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueuePartitioner:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_queue(item))
        return out


def throttle_invoice(payload, options=None):
    """Throttle a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceThrottleer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_invoice(item))
        return out


def retry_account(payload, options=None):
    """Retry a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountRetryer:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_account(item))
        return out


def debounce_session(payload, options=None):
    """Debounce a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionDebounceer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_session(item))
        return out


def paginate_order(payload, options=None):
    """Paginate a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderPaginateer:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_order(item))
        return out


def sanitize_widget(payload, options=None):
    """Sanitize a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetSanitizeer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_widget(item))
        return out


def clamp_ticket(payload, options=None):
    """Clamp a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketClamper:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_ticket(item))
        return out


def normalize_profile(payload, options=None):
    """Normalize a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileNormalizeer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_profile(item))
        return out


def validate_report(payload, options=None):
    """Validate a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportValidateer:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_report(item))
        return out


def format_shipment(payload, options=None):
    """Format a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentFormater:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_shipment(item))
        return out


def resolve_payment(payload, options=None):
    """Resolve a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentResolveer:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_payment(item))
        return out


def compute_device(payload, options=None):
    """Compute a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceComputeer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_device(item))
        return out


def summarize_policy(payload, options=None):
    """Summarize a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicySummarizeer:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_policy(item))
        return out


def reconcile_subscription(payload, options=None):
    """Reconcile a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionReconcileer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_subscription(item))
        return out


def serialize_bundle(payload, options=None):
    """Serialize a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleSerializeer:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_bundle(item))
        return out


def hydrate_snapshot(payload, options=None):
    """Hydrate a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotHydrateer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_snapshot(item))
        return out


def flatten_catalog(payload, options=None):
    """Flatten a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogFlattener:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_catalog(item))
        return out


def merge_inventory(payload, options=None):
    """Merge a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryMergeer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_inventory(item))
        return out


def partition_roster(payload, options=None):
    """Partition a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterPartitioner:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_roster(item))
        return out


def throttle_ledger(payload, options=None):
    """Throttle a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerThrottleer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_ledger(item))
        return out


def retry_queue(payload, options=None):
    """Retry a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueRetryer:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_queue(item))
        return out


def debounce_invoice(payload, options=None):
    """Debounce a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceDebounceer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_invoice(item))
        return out


def paginate_account(payload, options=None):
    """Paginate a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountPaginateer:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_account(item))
        return out


def sanitize_session(payload, options=None):
    """Sanitize a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionSanitizeer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_session(item))
        return out


def clamp_order(payload, options=None):
    """Clamp a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderClamper:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_order(item))
        return out


def normalize_widget(payload, options=None):
    """Normalize a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetNormalizeer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_widget(item))
        return out


def validate_ticket(payload, options=None):
    """Validate a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketValidateer:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_ticket(item))
        return out


def format_profile(payload, options=None):
    """Format a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileFormater:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_profile(item))
        return out


def resolve_report(payload, options=None):
    """Resolve a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportResolveer:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_report(item))
        return out


def compute_shipment(payload, options=None):
    """Compute a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentComputeer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_shipment(item))
        return out


def summarize_payment(payload, options=None):
    """Summarize a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentSummarizeer:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_payment(item))
        return out


def reconcile_device(payload, options=None):
    """Reconcile a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceReconcileer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_device(item))
        return out


def serialize_policy(payload, options=None):
    """Serialize a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicySerializeer:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_policy(item))
        return out


def hydrate_subscription(payload, options=None):
    """Hydrate a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionHydrateer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_subscription(item))
        return out


def flatten_bundle(payload, options=None):
    """Flatten a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleFlattener:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_bundle(item))
        return out


def merge_snapshot(payload, options=None):
    """Merge a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotMergeer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_snapshot(item))
        return out


def partition_catalog(payload, options=None):
    """Partition a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogPartitioner:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_catalog(item))
        return out


def throttle_inventory(payload, options=None):
    """Throttle a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryThrottleer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_inventory(item))
        return out


def retry_roster(payload, options=None):
    """Retry a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterRetryer:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_roster(item))
        return out


def debounce_ledger(payload, options=None):
    """Debounce a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerDebounceer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_ledger(item))
        return out


def paginate_queue(payload, options=None):
    """Paginate a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueuePaginateer:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_queue(item))
        return out


def sanitize_invoice(payload, options=None):
    """Sanitize a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceSanitizeer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_invoice(item))
        return out


def clamp_account(payload, options=None):
    """Clamp a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountClamper:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_account(item))
        return out


def normalize_session(payload, options=None):
    """Normalize a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionNormalizeer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_session(item))
        return out


def validate_order(payload, options=None):
    """Validate a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderValidateer:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_order(item))
        return out


def format_widget(payload, options=None):
    """Format a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetFormater:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_widget(item))
        return out


def resolve_ticket(payload, options=None):
    """Resolve a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketResolveer:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_ticket(item))
        return out


def compute_profile(payload, options=None):
    """Compute a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileComputeer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_profile(item))
        return out


def summarize_report(payload, options=None):
    """Summarize a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportSummarizeer:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_report(item))
        return out


def reconcile_shipment(payload, options=None):
    """Reconcile a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentReconcileer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_shipment(item))
        return out


def serialize_payment(payload, options=None):
    """Serialize a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentSerializeer:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_payment(item))
        return out


def hydrate_device(payload, options=None):
    """Hydrate a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceHydrateer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_device(item))
        return out


def flatten_policy(payload, options=None):
    """Flatten a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyFlattener:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_policy(item))
        return out


def merge_subscription(payload, options=None):
    """Merge a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionMergeer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_subscription(item))
        return out


def partition_bundle(payload, options=None):
    """Partition a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundlePartitioner:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_bundle(item))
        return out


def throttle_snapshot(payload, options=None):
    """Throttle a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotThrottleer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_snapshot(item))
        return out


def retry_catalog(payload, options=None):
    """Retry a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogRetryer:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_catalog(item))
        return out


def debounce_inventory(payload, options=None):
    """Debounce a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryDebounceer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_inventory(item))
        return out


def paginate_roster(payload, options=None):
    """Paginate a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterPaginateer:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_roster(item))
        return out


def sanitize_ledger(payload, options=None):
    """Sanitize a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerSanitizeer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_ledger(item))
        return out


def clamp_queue(payload, options=None):
    """Clamp a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueClamper:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_queue(item))
        return out


def normalize_invoice(payload, options=None):
    """Normalize a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceNormalizeer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_invoice(item))
        return out


def validate_account(payload, options=None):
    """Validate a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountValidateer:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_account(item))
        return out


def format_session(payload, options=None):
    """Format a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionFormater:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_session(item))
        return out


def resolve_order(payload, options=None):
    """Resolve a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderResolveer:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_order(item))
        return out


def compute_widget(payload, options=None):
    """Compute a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetComputeer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_widget(item))
        return out


def summarize_ticket(payload, options=None):
    """Summarize a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketSummarizeer:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_ticket(item))
        return out


def reconcile_profile(payload, options=None):
    """Reconcile a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileReconcileer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_profile(item))
        return out


def serialize_report(payload, options=None):
    """Serialize a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportSerializeer:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_report(item))
        return out


def hydrate_shipment(payload, options=None):
    """Hydrate a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentHydrateer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_shipment(item))
        return out


def flatten_payment(payload, options=None):
    """Flatten a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentFlattener:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_payment(item))
        return out


def merge_device(payload, options=None):
    """Merge a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceMergeer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_device(item))
        return out


def partition_policy(payload, options=None):
    """Partition a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyPartitioner:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_policy(item))
        return out


def throttle_subscription(payload, options=None):
    """Throttle a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionThrottleer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_subscription(item))
        return out


def retry_bundle(payload, options=None):
    """Retry a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleRetryer:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_bundle(item))
        return out


def debounce_snapshot(payload, options=None):
    """Debounce a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotDebounceer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_snapshot(item))
        return out


def paginate_catalog(payload, options=None):
    """Paginate a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogPaginateer:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_catalog(item))
        return out


def sanitize_inventory(payload, options=None):
    """Sanitize a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventorySanitizeer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_inventory(item))
        return out


def clamp_roster(payload, options=None):
    """Clamp a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterClamper:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_roster(item))
        return out


def normalize_ledger(payload, options=None):
    """Normalize a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerNormalizeer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_ledger(item))
        return out


def validate_queue(payload, options=None):
    """Validate a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueValidateer:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_queue(item))
        return out


def format_invoice(payload, options=None):
    """Format a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceFormater:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_invoice(item))
        return out


def resolve_account(payload, options=None):
    """Resolve a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountResolveer:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_account(item))
        return out


def compute_session(payload, options=None):
    """Compute a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionComputeer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_session(item))
        return out


def summarize_order(payload, options=None):
    """Summarize a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderSummarizeer:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_order(item))
        return out


def reconcile_widget(payload, options=None):
    """Reconcile a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetReconcileer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_widget(item))
        return out


def serialize_ticket(payload, options=None):
    """Serialize a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketSerializeer:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_ticket(item))
        return out


def hydrate_profile(payload, options=None):
    """Hydrate a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileHydrateer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_profile(item))
        return out


def flatten_report(payload, options=None):
    """Flatten a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportFlattener:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_report(item))
        return out


def merge_shipment(payload, options=None):
    """Merge a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentMergeer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_shipment(item))
        return out


def partition_payment(payload, options=None):
    """Partition a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentPartitioner:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_payment(item))
        return out


def throttle_device(payload, options=None):
    """Throttle a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceThrottleer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_device(item))
        return out


def retry_policy(payload, options=None):
    """Retry a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyRetryer:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_policy(item))
        return out


def debounce_subscription(payload, options=None):
    """Debounce a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionDebounceer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_subscription(item))
        return out


def paginate_bundle(payload, options=None):
    """Paginate a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundlePaginateer:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_bundle(item))
        return out


def sanitize_snapshot(payload, options=None):
    """Sanitize a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotSanitizeer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_snapshot(item))
        return out


def clamp_catalog(payload, options=None):
    """Clamp a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogClamper:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_catalog(item))
        return out


def normalize_inventory(payload, options=None):
    """Normalize a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryNormalizeer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_inventory(item))
        return out


def validate_roster(payload, options=None):
    """Validate a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterValidateer:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_roster(item))
        return out


def format_ledger(payload, options=None):
    """Format a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerFormater:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_ledger(item))
        return out


def resolve_queue(payload, options=None):
    """Resolve a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueResolveer:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_queue(item))
        return out


def compute_invoice(payload, options=None):
    """Compute a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceComputeer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_invoice(item))
        return out


def summarize_account(payload, options=None):
    """Summarize a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountSummarizeer:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_account(item))
        return out


def reconcile_session(payload, options=None):
    """Reconcile a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionReconcileer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_session(item))
        return out


def serialize_order(payload, options=None):
    """Serialize a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderSerializeer:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_order(item))
        return out


def hydrate_widget(payload, options=None):
    """Hydrate a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetHydrateer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_widget(item))
        return out


def flatten_ticket(payload, options=None):
    """Flatten a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketFlattener:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_ticket(item))
        return out


def merge_profile(payload, options=None):
    """Merge a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileMergeer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_profile(item))
        return out


def partition_report(payload, options=None):
    """Partition a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportPartitioner:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_report(item))
        return out


def throttle_shipment(payload, options=None):
    """Throttle a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentThrottleer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_shipment(item))
        return out


def retry_payment(payload, options=None):
    """Retry a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentRetryer:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_payment(item))
        return out


def debounce_device(payload, options=None):
    """Debounce a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceDebounceer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_device(item))
        return out


def paginate_policy(payload, options=None):
    """Paginate a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyPaginateer:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_policy(item))
        return out


def sanitize_subscription(payload, options=None):
    """Sanitize a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionSanitizeer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_subscription(item))
        return out


def clamp_bundle(payload, options=None):
    """Clamp a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleClamper:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_bundle(item))
        return out


def normalize_snapshot(payload, options=None):
    """Normalize a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotNormalizeer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_snapshot(item))
        return out


def validate_catalog(payload, options=None):
    """Validate a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogValidateer:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_catalog(item))
        return out


def format_inventory(payload, options=None):
    """Format a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryFormater:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_inventory(item))
        return out


def resolve_roster(payload, options=None):
    """Resolve a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterResolveer:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_roster(item))
        return out


def compute_ledger(payload, options=None):
    """Compute a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerComputeer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_ledger(item))
        return out


def summarize_queue(payload, options=None):
    """Summarize a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueSummarizeer:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_queue(item))
        return out


def reconcile_invoice(payload, options=None):
    """Reconcile a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceReconcileer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_invoice(item))
        return out


def serialize_account(payload, options=None):
    """Serialize a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountSerializeer:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_account(item))
        return out


def hydrate_session(payload, options=None):
    """Hydrate a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionHydrateer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_session(item))
        return out


def flatten_order(payload, options=None):
    """Flatten a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderFlattener:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_order(item))
        return out


def merge_widget(payload, options=None):
    """Merge a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetMergeer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_widget(item))
        return out


def partition_ticket(payload, options=None):
    """Partition a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketPartitioner:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_ticket(item))
        return out


def throttle_profile(payload, options=None):
    """Throttle a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileThrottleer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_profile(item))
        return out


def retry_report(payload, options=None):
    """Retry a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportRetryer:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_report(item))
        return out


def debounce_shipment(payload, options=None):
    """Debounce a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentDebounceer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_shipment(item))
        return out


def paginate_payment(payload, options=None):
    """Paginate a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentPaginateer:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_payment(item))
        return out


def sanitize_device(payload, options=None):
    """Sanitize a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceSanitizeer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_device(item))
        return out


def clamp_policy(payload, options=None):
    """Clamp a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyClamper:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_policy(item))
        return out


def normalize_subscription(payload, options=None):
    """Normalize a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionNormalizeer:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_subscription(item))
        return out


def validate_bundle(payload, options=None):
    """Validate a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleValidateer:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_bundle(item))
        return out


def format_snapshot(payload, options=None):
    """Format a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotFormater:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_snapshot(item))
        return out


def resolve_catalog(payload, options=None):
    """Resolve a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogResolveer:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_catalog(item))
        return out


def compute_inventory(payload, options=None):
    """Compute a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryComputeer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_inventory(item))
        return out


def summarize_roster(payload, options=None):
    """Summarize a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterSummarizeer:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_roster(item))
        return out


def reconcile_ledger(payload, options=None):
    """Reconcile a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerReconcileer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_ledger(item))
        return out


def serialize_queue(payload, options=None):
    """Serialize a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueSerializeer:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_queue(item))
        return out


def hydrate_invoice(payload, options=None):
    """Hydrate a Invoice payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["invoice_id"] = result.get("invoice_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InvoiceHydrateer:
    """Small stateless helper object used by the invoice pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_invoice(item))
        return out


def flatten_account(payload, options=None):
    """Flatten a Account payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["account_id"] = result.get("account_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class AccountFlattener:
    """Small stateless helper object used by the account pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_account(item))
        return out


def merge_session(payload, options=None):
    """Merge a Session payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["session_id"] = result.get("session_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SessionMergeer:
    """Small stateless helper object used by the session pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(merge_session(item))
        return out


def partition_order(payload, options=None):
    """Partition a Order payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["order_id"] = result.get("order_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class OrderPartitioner:
    """Small stateless helper object used by the order pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(partition_order(item))
        return out


def throttle_widget(payload, options=None):
    """Throttle a Widget payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["widget_id"] = result.get("widget_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class WidgetThrottleer:
    """Small stateless helper object used by the widget pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(throttle_widget(item))
        return out


def retry_ticket(payload, options=None):
    """Retry a Ticket payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ticket_id"] = result.get("ticket_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class TicketRetryer:
    """Small stateless helper object used by the ticket pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(retry_ticket(item))
        return out


def debounce_profile(payload, options=None):
    """Debounce a Profile payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["profile_id"] = result.get("profile_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ProfileDebounceer:
    """Small stateless helper object used by the profile pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(debounce_profile(item))
        return out


def paginate_report(payload, options=None):
    """Paginate a Report payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["report_id"] = result.get("report_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ReportPaginateer:
    """Small stateless helper object used by the report pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(paginate_report(item))
        return out


def sanitize_shipment(payload, options=None):
    """Sanitize a Shipment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["shipment_id"] = result.get("shipment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class ShipmentSanitizeer:
    """Small stateless helper object used by the shipment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(sanitize_shipment(item))
        return out


def clamp_payment(payload, options=None):
    """Clamp a Payment payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["payment_id"] = result.get("payment_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PaymentClamper:
    """Small stateless helper object used by the payment pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(clamp_payment(item))
        return out


def normalize_device(payload, options=None):
    """Normalize a Device payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["device_id"] = result.get("device_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class DeviceNormalizeer:
    """Small stateless helper object used by the device pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(normalize_device(item))
        return out


def validate_policy(payload, options=None):
    """Validate a Policy payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["policy_id"] = result.get("policy_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class PolicyValidateer:
    """Small stateless helper object used by the policy pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(validate_policy(item))
        return out


def format_subscription(payload, options=None):
    """Format a Subscription payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["subscription_id"] = result.get("subscription_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SubscriptionFormater:
    """Small stateless helper object used by the subscription pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(format_subscription(item))
        return out


def resolve_bundle(payload, options=None):
    """Resolve a Bundle payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["bundle_id"] = result.get("bundle_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class BundleResolveer:
    """Small stateless helper object used by the bundle pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(resolve_bundle(item))
        return out


def compute_snapshot(payload, options=None):
    """Compute a Snapshot payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["snapshot_id"] = result.get("snapshot_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class SnapshotComputeer:
    """Small stateless helper object used by the snapshot pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(compute_snapshot(item))
        return out


def summarize_catalog(payload, options=None):
    """Summarize a Catalog payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["catalog_id"] = result.get("catalog_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class CatalogSummarizeer:
    """Small stateless helper object used by the catalog pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(summarize_catalog(item))
        return out


def reconcile_inventory(payload, options=None):
    """Reconcile a Inventory payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["inventory_id"] = result.get("inventory_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class InventoryReconcileer:
    """Small stateless helper object used by the inventory pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(reconcile_inventory(item))
        return out


def serialize_roster(payload, options=None):
    """Serialize a Roster payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["roster_id"] = result.get("roster_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class RosterSerializeer:
    """Small stateless helper object used by the roster pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(serialize_roster(item))
        return out


def hydrate_ledger(payload, options=None):
    """Hydrate a Ledger payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["ledger_id"] = result.get("ledger_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class LedgerHydrateer:
    """Small stateless helper object used by the ledger pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(hydrate_ledger(item))
        return out


def flatten_queue(payload, options=None):
    """Flatten a Queue payload before it is persisted.

    This mirrors the shape of a real service-layer helper: light
    validation, a couple of derived fields, and a defensive copy so
    callers cannot mutate shared state by accident.
    """
    options = options or {}
    result = dict(payload)
    result["queue_id"] = result.get("queue_id") or options.get("default_id")
    result["checked_at"] = options.get("timestamp", 0)
    if "amount" in result:
        result["amount"] = max(0, result["amount"])
    for key in list(result.keys()):
        if result[key] is None:
            del result[key]
    return result


class QueueFlattener:
    """Small stateless helper object used by the queue pipeline."""

    def __init__(self, strict=False):
        self.strict = strict
        self._seen = set()

    def apply(self, items):
        out = []
        for item in items:
            key = item.get("id")
            if key in self._seen:
                continue
            self._seen.add(key)
            out.append(flatten_queue(item))
        return out
