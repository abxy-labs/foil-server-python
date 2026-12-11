from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Generic, TypeVar

T = TypeVar("T")


@dataclass(frozen=True)
class ListResult(Generic[T]):
    items: list[T]
    limit: int
    has_more: bool
    next_cursor: str | None = None


@dataclass(frozen=True)
class DecisionManipulation:
    score: int | None
    verdict: str | None


@dataclass(frozen=True)
class Decision:
    event_id: str
    verdict: str | None
    """Deprecated legacy verdict. ``None`` for organizations that receive only the automation and anomaly scores, which includes every organization created after this change. Read ``automation`` and ``anomaly`` instead."""
    risk_score: int | None
    """Deprecated legacy risk score, from 0 to 100. ``None`` for organizations that receive only the automation and anomaly scores. Read ``automation`` and ``anomaly`` instead."""
    phase: str | None
    is_provisional: bool | None
    manipulation: DecisionManipulation | None
    """Deprecated legacy manipulation assessment. ``None`` when Foil has none, and always ``None`` for organizations that receive only the automation and anomaly scores."""
    evaluation_duration_ms: int | None
    evaluated_at: str
    automation: AutomationScore | None = None
    """Whether a person or automation drove the session. ``None`` when split scores are disabled for your organization or the automation score is unavailable."""
    anomaly: AnomalyScore | None = None
    """How unusual the device and network look. ``None`` when split scores are disabled for your organization or the anomaly score is unavailable.

    Its sides carry no reasons here, so ``reasons`` is an empty list.
    """


@dataclass(frozen=True)
class VisitorFingerprintLink:
    object: str
    id: str
    confidence: int | None
    identified_at: str | None


@dataclass(frozen=True)
class RequestContext:
    user_agent: str
    url: str
    screen_size: str | None
    is_touch_capable: bool | None
    ip_address: str


@dataclass(frozen=True)
class SessionDetailRequest:
    url: str
    referrer: str | None
    user_agent: str


@dataclass(frozen=True)
class SessionDecision:
    event_id: str
    automation_status: str | None
    """Deprecated legacy verdict. ``None`` for organizations that receive only the automation and anomaly scores, which includes every organization created after this change. Read ``automation`` and ``anomaly`` instead."""
    risk_score: int | None
    """Deprecated legacy risk score, from 0 to 100. ``None`` for organizations that receive only the automation and anomaly scores. Read ``automation`` and ``anomaly`` instead."""
    evaluation_phase: str | None
    decision_status: str
    evaluated_at: str
    automation: AutomationScore | None = None
    """Whether a person or automation drove the session. ``None`` when split scores are disabled for your organization or the automation score is unavailable."""
    anomaly: AnomalyScore | None = None
    """How unusual the device and network look. ``None`` when split scores are disabled for your organization or the anomaly score is unavailable.

    Only the current ``decision`` lists reasons on each side; in ``previous_decisions`` they are empty lists.
    """


@dataclass(frozen=True)
class AutomationScore:
    """Whether a person or automation drove the session."""

    verdict: str
    """``"bot"``, ``"human"`` or ``"inconclusive"``."""
    score: int
    """How strongly the evidence points to automation, from 0 to 100."""


@dataclass(frozen=True)
class AnomalyReason:
    key: str
    label: str


@dataclass(frozen=True)
class AnomalySide:
    level: str
    """``"clean"``, ``"notice"``, ``"elevated"`` or ``"high_risk"``."""
    score: int
    reasons: list[AnomalyReason]


@dataclass(frozen=True)
class AnomalyScore:
    """How unusual the device and network look, whoever drove the session."""

    level: str
    """``"clean"``, ``"notice"``, ``"elevated"`` or ``"high_risk"``."""
    score: int
    device: AnomalySide
    network: AnomalySide


@dataclass(frozen=True)
class SessionEvaluationDecision:
    event_id: str
    phase: str | None
    """``"snapshot"``, ``"behavioral"`` or ``None``."""
    is_provisional: bool
    automation: AutomationScore
    anomaly: AnomalyScore
    evaluated_at: str


@dataclass(frozen=True)
class DeviceCluster:
    """The physical device Foil links this session to, across browsers and visitor fingerprints."""

    object: str
    id: str
    confidence: int
    matched_by: str | None
    """``"visitor_membership"``, ``"fingerprint"``, ``"new"`` or ``None``."""


@dataclass(frozen=True)
class SessionEmbed:
    """Where the page that ran the Foil agent was embedded."""

    frame_depth: int
    frame_type: str
    """``"top"``, ``"iframe"`` or ``"nested-iframe"``."""
    cross_origin_parent: bool
    sandbox_flags: str | None
    frame_element_accessible: bool
    host_env: str
    """For example ``"browser"``, ``"android-webview"``, ``"ios-webview"``, ``"electron"`` or ``"unknown"``."""
    host_app_hint: str | None
    ancestor_origin: str | None


@dataclass(frozen=True)
class Session:
    """A Foil session with its automation and anomaly decision.

    Fields that need a decision are ``None``, or empty lists, until the session has one.
    """

    session_id: str
    created_at: str | None
    client_user_id: str | None
    client_application_id: str | None
    client_session_id: str | None
    visitor_fingerprint: dict[str, Any] | None
    device_cluster: DeviceCluster | None
    decision: SessionEvaluationDecision | None
    attribution: dict[str, Any] | None
    web_bot_auth: dict[str, Any] | None
    highlights: list[dict[str, Any]]
    runtime_integrity: dict[str, Any] | None
    network: dict[str, Any] | None
    connection_fingerprint: dict[str, Any] | None
    request: SessionDetailRequest | None
    browser: dict[str, Any] | None
    device: dict[str, Any] | None
    embed: SessionEmbed | None
    signals_fired: list[dict[str, Any]]


@dataclass(frozen=True)
class SessionEvaluation(Session):
    status: str
    """``"ready"`` when the result you waited for is in the response, ``"pending"`` when the wait ended first."""


@dataclass(frozen=True)
class SessionSummary:
    object: str
    id: str
    created_at: str | None
    client_user_id: str | None
    client_application_id: str | None
    client_session_id: str | None
    latest_decision: Decision
    visitor_fingerprint: VisitorFingerprintLink | None


@dataclass(frozen=True)
class SessionDetail:
    object: str
    id: str
    created_at: str | None
    client_user_id: str | None
    client_application_id: str | None
    client_session_id: str | None
    decision: SessionDecision
    highlights: list[dict[str, Any]]
    attribution: dict[str, Any] | None
    web_bot_auth: dict[str, Any] | None
    network: dict[str, Any]
    runtime_integrity: dict[str, Any]
    native_runtime_integrity: dict[str, Any] | None
    native_app: dict[str, Any] | None
    native_carrier: dict[str, Any] | None
    native_motion_print: dict[str, Any] | None
    device_identity: dict[str, Any] | None
    install_id: str | None
    visitor_fingerprint: dict[str, Any] | None
    connection_fingerprint: dict[str, Any]
    previous_decisions: list[SessionDecision]
    request: SessionDetailRequest
    browser: dict[str, Any]
    device: dict[str, Any]
    analysis_coverage: dict[str, bool]
    signals_fired: list[dict[str, Any]]
    client_telemetry: dict[str, Any]


@dataclass(frozen=True)
class VisitorFingerprintLifecycle:
    first_seen_at: str
    last_seen_at: str
    seen_count: int
    expires_at: str
    """Deprecated: always ``9999-12-31T00:00:00.000Z``. Visitor IDs do not expire."""


@dataclass(frozen=True)
class VisitorFingerprintLatestRequest:
    user_agent: str
    ip_address: str


@dataclass(frozen=True)
class VisitorFingerprintStorage:
    """Deprecated: every flag is ``False`` from ``/v1/fingerprints``.

    Treat the flags as unavailable, not as evidence that a store was absent.
    """

    cookies: bool
    local_storage: bool
    indexed_db: bool
    service_worker: bool
    window_name: bool


@dataclass(frozen=True)
class VisitorFingerprintAnchors:
    """Deprecated: every hash is ``None`` from ``/v1/fingerprints``."""

    webgl_hash: str | None
    parameters_hash: str | None
    audio_hash: str | None


@dataclass(frozen=True)
class VisitorFingerprintSummary:
    object: str
    id: str
    lifecycle: VisitorFingerprintLifecycle
    latest_request: VisitorFingerprintLatestRequest
    storage: VisitorFingerprintStorage
    anchors: VisitorFingerprintAnchors


@dataclass(frozen=True)
class ScoreBreakdown:
    categories: dict[str, int]


@dataclass(frozen=True)
class VisitorFingerprintSessionSummary:
    session_id: str
    decision: Decision
    request: RequestContext
    score_breakdown: ScoreBreakdown


@dataclass(frozen=True)
class VisitorFingerprintComponents:
    vector: list[int]
    """Deprecated: always empty from ``/v1/fingerprints``."""


@dataclass(frozen=True)
class VisitorFingerprintActivity:
    sessions: list[VisitorFingerprintSessionSummary]


@dataclass(frozen=True)
class VisitorFingerprintDetail(VisitorFingerprintSummary):
    components: VisitorFingerprintComponents
    activity: VisitorFingerprintActivity


@dataclass(frozen=True)
class Organization:
    object: str
    id: str
    name: str
    slug: str
    status: str
    created_at: str
    updated_at: str | None


@dataclass(frozen=True)
class ApiKey:
    object: str
    id: str
    type: str
    name: str
    environment: str
    allowed_origins: list[str] | None
    scopes: list[str] | None
    rate_limit: int | None
    status: str
    key_preview: str
    display_key: str | None
    last_used_at: str | None
    created_at: str
    rotated_at: str | None
    revoked_at: str | None
    grace_expires_at: str | None


@dataclass(frozen=True)
class IssuedApiKey(ApiKey):
    revealed_key: str


@dataclass(frozen=True)
class WebhookEndpoint:
    object: str
    id: str
    name: str
    url: str
    status: str
    event_types: list[str]
    created_at: str
    updated_at: str
    signing_secret: str | None = None


@dataclass(frozen=True)
class WebhookDelivery:
    object: str
    id: str
    event_id: str
    endpoint_id: str
    event_type: str
    status: str
    attempts: int
    response_status: int | None
    response_body: str | None
    error: str | None
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class EventSubject:
    type: str
    id: str


@dataclass(frozen=True)
class Event:
    object: str
    id: str
    type: str
    subject: EventSubject
    data: dict[str, Any]
    webhook_deliveries: list[WebhookDelivery]
    created_at: str


@dataclass(frozen=True)
class WebhookTest:
    object: str
    event_id: str
    delivery_ids: list[str]
    latest_delivery: WebhookDelivery | None


@dataclass(frozen=True)
class WebhookEventEnvelope:
    id: str
    object: str
    type: str
    created: str
    data: dict[str, Any]


@dataclass(frozen=True)
class VerifiedFoilSignal:
    id: str
    category: str
    confidence: str
    score: int
    raw: dict[str, Any]


@dataclass(frozen=True)
class Attribution:
    bot: dict[str, Any] | None
    raw: dict[str, Any]


@dataclass(frozen=True)
class VerifiedFoilToken:
    object: str
    session_id: str
    decision: Decision
    request: RequestContext
    visitor_fingerprint: VisitorFingerprintLink | None
    signals: list[VerifiedFoilSignal]
    score_breakdown: ScoreBreakdown
    attribution: Attribution
    embed: dict[str, Any] | None
    raw: dict[str, Any]


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    data: VerifiedFoilToken | None = None
    error: Exception | None = None


@dataclass(frozen=True)
class Feedback:
    id: str
    object: str
    target: dict[str, Any]
    batch_id: str | None
    channel: str
    created_at: str
    retracted_at: str | None
    label: dict[str, Any] | None = None
    detection_feedback: dict[str, Any] | None = None
    confidence: str | None = None
    source: dict[str, Any] | None = None
    external_id: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class FeedbackBatch:
    id: str
    object: str
    title: str | None
    note: str | None
    external_id: str | None
    channel: str
    item_count: int
    active_item_count: int
    created_at: str
    retracted_at: str | None
