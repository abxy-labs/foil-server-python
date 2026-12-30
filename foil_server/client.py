from __future__ import annotations

import os
from typing import Any, Iterator
from urllib.parse import quote

import httpx

from .errors import FoilApiError, FoilConfigurationError
from .types import (
    AnomalyReason,
    AnomalyScore,
    AnomalySide,
    ApiKey,
    Attribution,
    AutomationScore,
    Decision,
    DecisionManipulation,
    DeviceCluster,
    Event,
    EventSubject,
    Feedback,
    FeedbackBatch,
    IssuedApiKey,
    ListResult,
    RequestContext,
    ScoreBreakdown,
    Session,
    SessionEvaluationDecision,
    SessionDetail,
    SessionDecision,
    SessionDetailRequest,
    SessionEmbed,
    SessionEvaluation,
    SessionSummary,
    Organization,
    VerifiedFoilSignal,
    VerificationResult,
    VerifiedFoilToken,
    VisitorFingerprintActivity,
    VisitorFingerprintAnchors,
    VisitorFingerprintComponents,
    VisitorFingerprintDetail,
    VisitorFingerprintLatestRequest,
    VisitorFingerprintLifecycle,
    VisitorFingerprintLink,
    VisitorFingerprintSessionSummary,
    VisitorFingerprintStorage,
    VisitorFingerprintSummary,
    WebhookDelivery,
    WebhookEndpoint,
    WebhookTest,
)

DEFAULT_BASE_URL = "https://api.usefoil.com"
DEFAULT_TIMEOUT = 30.0
DEFAULT_EVALUATE_TIMEOUT_MS = 5000
EVALUATE_TIMEOUT_HEADROOM_MS = 10_000
SDK_CLIENT_HEADER = "foil-server-python/0.1.0"


def _parse_retry_after(value: str | None) -> int | None:
    """Return a ``Retry-After`` header in whole seconds, or ``None`` unless it is a non-negative integer."""
    if value is None:
        return None
    value = value.strip()
    if not value.isascii() or not value.isdigit():
        return None
    return int(value)


def _compact_query(query: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in query.items() if value is not None}


def _optional_deprecated_str(value: Any) -> str | None:
    """Read a deprecated field. Absent or ``null`` gives ``None``."""
    return None if value is None else str(value)


def _optional_deprecated_int(value: Any) -> int | None:
    """Read a deprecated field. Absent or ``null`` gives ``None``."""
    return None if value is None else int(value)


def _parse_decision(data: dict[str, Any]) -> Decision:
    manipulation_raw = data.get("manipulation")
    manipulation = None
    if isinstance(manipulation_raw, dict):
        manipulation = DecisionManipulation(
            score=int(manipulation_raw["score"]) if isinstance(manipulation_raw.get("score"), int) else None,
            verdict=manipulation_raw.get("verdict")
            if isinstance(manipulation_raw.get("verdict"), str) or manipulation_raw.get("verdict") is None
            else None,
        )

    return Decision(
        event_id=str(data["event_id"]),
        verdict=_optional_deprecated_str(data.get("verdict")),
        risk_score=_optional_deprecated_int(data.get("risk_score")),
        phase=data.get("phase") if isinstance(data.get("phase"), str) or data.get("phase") is None else None,
        is_provisional=data.get("is_provisional")
        if isinstance(data.get("is_provisional"), bool) or data.get("is_provisional") is None
        else None,
        manipulation=manipulation,
        evaluation_duration_ms=int(data["evaluation_duration_ms"])
        if isinstance(data.get("evaluation_duration_ms"), int)
        else None,
        evaluated_at=str(data["evaluated_at"]),
        automation=_parse_automation_score(data.get("automation")),
        anomaly=_parse_anomaly_score(data.get("anomaly")),
    )


def _parse_request_context(data: dict[str, Any]) -> RequestContext:
    return RequestContext(
        user_agent=str(data["user_agent"]),
        url=str(data["url"]),
        screen_size=data.get("screen_size")
        if isinstance(data.get("screen_size"), str) or data.get("screen_size") is None
        else None,
        is_touch_capable=data.get("is_touch_capable")
        if isinstance(data.get("is_touch_capable"), bool) or data.get("is_touch_capable") is None
        else None,
        ip_address=str(data["ip_address"]),
    )


def _parse_session_detail_request(data: dict[str, Any]) -> SessionDetailRequest:
    return SessionDetailRequest(
        url=str(data["url"]),
        referrer=data.get("referrer")
        if isinstance(data.get("referrer"), str) or data.get("referrer") is None
        else None,
        user_agent=str(data["user_agent"]),
    )


def _parse_session_detail_decision(data: dict[str, Any]) -> SessionDecision:
    return SessionDecision(
        event_id=str(data["event_id"]),
        automation_status=_optional_deprecated_str(data.get("automation_status")),
        risk_score=_optional_deprecated_int(data.get("risk_score")),
        evaluation_phase=data.get("evaluation_phase")
        if isinstance(data.get("evaluation_phase"), str) or data.get("evaluation_phase") is None
        else None,
        decision_status=str(data["decision_status"]),
        evaluated_at=str(data["evaluated_at"]),
        automation=_parse_automation_score(data.get("automation")),
        anomaly=_parse_anomaly_score(data.get("anomaly")),
    )


def _optional_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _optional_dict(value: Any) -> dict[str, Any] | None:
    return dict(value) if isinstance(value, dict) else None


def _parse_anomaly_side(data: dict[str, Any]) -> AnomalySide:
    reasons_raw = data.get("reasons")
    return AnomalySide(
        level=str(data["level"]),
        score=int(data["score"]),
        reasons=[
            AnomalyReason(key=str(item["key"]), label=str(item["label"]))
            for item in (reasons_raw if isinstance(reasons_raw, list) else [])
            if isinstance(item, dict)
        ],
    )


def _build_automation_score(data: dict[str, Any]) -> AutomationScore:
    return AutomationScore(verdict=str(data["verdict"]), score=int(data["score"]))


def _build_anomaly_score(data: dict[str, Any]) -> AnomalyScore:
    return AnomalyScore(
        level=str(data["level"]),
        score=int(data["score"]),
        device=_parse_anomaly_side(dict(data["device"])),
        network=_parse_anomaly_side(dict(data["network"])),
    )


def _parse_automation_score(value: Any) -> AutomationScore | None:
    """Parse an optional automation score. A missing key and ``null`` both give ``None``."""
    return _build_automation_score(value) if isinstance(value, dict) else None


def _parse_anomaly_score(value: Any) -> AnomalyScore | None:
    """Parse an optional anomaly score. A missing key and ``null`` both give ``None``."""
    return _build_anomaly_score(value) if isinstance(value, dict) else None


def _parse_session_decision(data: dict[str, Any]) -> SessionEvaluationDecision:
    return SessionEvaluationDecision(
        event_id=str(data["event_id"]),
        phase=_optional_str(data.get("phase")),
        is_provisional=bool(data["is_provisional"]),
        automation=_build_automation_score(dict(data["automation"])),
        anomaly=_build_anomaly_score(dict(data["anomaly"])),
        evaluated_at=str(data["evaluated_at"]),
    )


def _parse_device_cluster(data: dict[str, Any]) -> DeviceCluster:
    return DeviceCluster(
        object=str(data["object"]),
        id=str(data["id"]),
        confidence=int(data["confidence"]),
        matched_by=_optional_str(data.get("matched_by")),
    )


def _parse_session_embed(data: dict[str, Any]) -> SessionEmbed:
    return SessionEmbed(
        frame_depth=int(data["frame_depth"]),
        frame_type=str(data["frame_type"]),
        cross_origin_parent=bool(data["cross_origin_parent"]),
        sandbox_flags=_optional_str(data.get("sandbox_flags")),
        frame_element_accessible=bool(data["frame_element_accessible"]),
        host_env=str(data["host_env"]),
        host_app_hint=_optional_str(data.get("host_app_hint")),
        ancestor_origin=_optional_str(data.get("ancestor_origin")),
    )


def _parse_session(data: dict[str, Any]) -> Session:
    device_cluster = data.get("device_cluster")
    decision = data.get("decision")
    request = data.get("request")
    embed = data.get("embed")
    return Session(
        session_id=str(data["session_id"]),
        created_at=_optional_str(data.get("created_at")),
        client_user_id=_optional_str(data.get("client_user_id")),
        client_application_id=_optional_str(data.get("client_application_id")),
        client_session_id=_optional_str(data.get("client_session_id")),
        visitor_fingerprint=_optional_dict(data.get("visitor_fingerprint")),
        device_cluster=_parse_device_cluster(dict(device_cluster)) if isinstance(device_cluster, dict) else None,
        decision=_parse_session_decision(dict(decision)) if isinstance(decision, dict) else None,
        attribution=_optional_dict(data.get("attribution")),
        web_bot_auth=_optional_dict(data.get("web_bot_auth")),
        highlights=[dict(item) for item in data.get("highlights") or [] if isinstance(item, dict)],
        runtime_integrity=_optional_dict(data.get("runtime_integrity")),
        network=_optional_dict(data.get("network")),
        connection_fingerprint=_optional_dict(data.get("connection_fingerprint")),
        request=_parse_session_detail_request(dict(request)) if isinstance(request, dict) else None,
        browser=_optional_dict(data.get("browser")),
        device=_optional_dict(data.get("device")),
        embed=_parse_session_embed(dict(embed)) if isinstance(embed, dict) else None,
        signals_fired=[dict(item) for item in data.get("signals_fired") or [] if isinstance(item, dict)],
    )


def _parse_session_evaluation(data: dict[str, Any]) -> SessionEvaluation:
    session = _parse_session(data)
    return SessionEvaluation(**session.__dict__, status=str(data["status"]))


def _evaluate_timeout(configured: httpx.Timeout, timeout_ms: int | None) -> httpx.Timeout:
    """Extend only the response read timeout, preserving unbounded reads."""
    wait_ms = timeout_ms if timeout_ms is not None else DEFAULT_EVALUATE_TIMEOUT_MS
    minimum = (wait_ms + EVALUATE_TIMEOUT_HEADROOM_MS) / 1000
    return httpx.Timeout(
        connect=configured.connect,
        read=None if configured.read is None else max(configured.read, minimum),
        write=configured.write,
        pool=configured.pool,
    )


def _parse_visitor_fingerprint_link(data: dict[str, Any] | None) -> VisitorFingerprintLink | None:
    if data is None:
        return None
    return VisitorFingerprintLink(
        object=str(data["object"]),
        id=str(data["id"]),
        confidence=int(data["confidence"]) if isinstance(data.get("confidence"), int) else None,
        identified_at=data.get("identified_at")
        if isinstance(data.get("identified_at"), str) or data.get("identified_at") is None
        else None,
    )


def _parse_session_summary(data: dict[str, Any]) -> SessionSummary:
    return SessionSummary(
        object=str(data["object"]),
        id=str(data["id"]),
        created_at=data.get("created_at"),
        client_user_id=data.get("client_user_id")
        if isinstance(data.get("client_user_id"), str) or data.get("client_user_id") is None
        else None,
        client_application_id=data.get("client_application_id")
        if isinstance(data.get("client_application_id"), str) or data.get("client_application_id") is None
        else None,
        client_session_id=data.get("client_session_id")
        if isinstance(data.get("client_session_id"), str) or data.get("client_session_id") is None
        else None,
        latest_decision=_parse_decision(dict(data["latest_decision"])),
        visitor_fingerprint=_parse_visitor_fingerprint_link(data.get("visitor_fingerprint")),
    )


def _parse_session_detail(data: dict[str, Any]) -> SessionDetail:
    return SessionDetail(
        object=str(data["object"]),
        id=str(data["id"]),
        created_at=data.get("created_at"),
        client_user_id=data.get("client_user_id")
        if isinstance(data.get("client_user_id"), str) or data.get("client_user_id") is None
        else None,
        client_application_id=data.get("client_application_id")
        if isinstance(data.get("client_application_id"), str) or data.get("client_application_id") is None
        else None,
        client_session_id=data.get("client_session_id")
        if isinstance(data.get("client_session_id"), str) or data.get("client_session_id") is None
        else None,
        decision=_parse_session_detail_decision(dict(data["decision"])),
        highlights=[dict(item) for item in data.get("highlights", []) if isinstance(item, dict)],
        attribution=dict(data.get("attribution")) if isinstance(data.get("attribution"), dict) else None,
        web_bot_auth=dict(data.get("web_bot_auth")) if isinstance(data.get("web_bot_auth"), dict) else None,
        network=dict(data.get("network", {})) if isinstance(data.get("network"), dict) else {},
        runtime_integrity=dict(data.get("runtime_integrity", {}))
        if isinstance(data.get("runtime_integrity"), dict)
        else {},
        native_runtime_integrity=dict(data.get("native_runtime_integrity"))
        if isinstance(data.get("native_runtime_integrity"), dict)
        else None,
        native_app=dict(data.get("native_app")) if isinstance(data.get("native_app"), dict) else None,
        native_carrier=dict(data.get("native_carrier")) if isinstance(data.get("native_carrier"), dict) else None,
        native_motion_print=dict(data.get("native_motion_print"))
        if isinstance(data.get("native_motion_print"), dict)
        else None,
        device_identity=dict(data.get("device_identity")) if isinstance(data.get("device_identity"), dict) else None,
        install_id=data.get("install_id") if isinstance(data.get("install_id"), str) else None,
        visitor_fingerprint=dict(data.get("visitor_fingerprint"))
        if isinstance(data.get("visitor_fingerprint"), dict)
        else None,
        connection_fingerprint=dict(data.get("connection_fingerprint", {}))
        if isinstance(data.get("connection_fingerprint"), dict)
        else {},
        previous_decisions=[_parse_session_detail_decision(dict(item)) for item in data.get("previous_decisions", [])],
        request=_parse_session_detail_request(dict(data["request"])),
        browser=dict(data.get("browser", {})) if isinstance(data.get("browser"), dict) else {},
        device=dict(data.get("device", {})) if isinstance(data.get("device"), dict) else {},
        analysis_coverage={
            str(key): bool(value)
            for key, value in dict(data.get("analysis_coverage", {})).items()
            if isinstance(key, str)
        }
        if isinstance(data.get("analysis_coverage"), dict)
        else {},
        signals_fired=[dict(item) for item in data.get("signals_fired", []) if isinstance(item, dict)],
        client_telemetry=dict(data.get("client_telemetry", {}))
        if isinstance(data.get("client_telemetry"), dict)
        else {},
    )


def _parse_visitor_fingerprint_summary(data: dict[str, Any]) -> VisitorFingerprintSummary:
    lifecycle_raw = dict(data["lifecycle"])
    latest_request_raw = dict(data["latest_request"])
    storage_raw = dict(data["storage"])
    anchors_raw = dict(data["anchors"])

    return VisitorFingerprintSummary(
        object=str(data["object"]),
        id=str(data["id"]),
        lifecycle=VisitorFingerprintLifecycle(
            first_seen_at=str(lifecycle_raw["first_seen_at"]),
            last_seen_at=str(lifecycle_raw["last_seen_at"]),
            seen_count=int(lifecycle_raw["seen_count"]),
            expires_at=str(lifecycle_raw["expires_at"]),
        ),
        latest_request=VisitorFingerprintLatestRequest(
            user_agent=str(latest_request_raw["user_agent"]),
            ip_address=str(latest_request_raw["ip_address"]),
        ),
        storage=VisitorFingerprintStorage(
            cookies=bool(storage_raw["cookies"]),
            local_storage=bool(storage_raw["local_storage"]),
            indexed_db=bool(storage_raw["indexed_db"]),
            service_worker=bool(storage_raw["service_worker"]),
            window_name=bool(storage_raw["window_name"]),
        ),
        anchors=VisitorFingerprintAnchors(
            webgl_hash=anchors_raw.get("webgl_hash")
            if isinstance(anchors_raw.get("webgl_hash"), str) or anchors_raw.get("webgl_hash") is None
            else None,
            parameters_hash=anchors_raw.get("parameters_hash")
            if isinstance(anchors_raw.get("parameters_hash"), str) or anchors_raw.get("parameters_hash") is None
            else None,
            audio_hash=anchors_raw.get("audio_hash")
            if isinstance(anchors_raw.get("audio_hash"), str) or anchors_raw.get("audio_hash") is None
            else None,
        ),
    )


def _parse_score_breakdown(data: dict[str, Any]) -> ScoreBreakdown:
    categories_raw = data.get("categories", {})
    categories = (
        {str(key): int(value) for key, value in dict(categories_raw).items()}
        if isinstance(categories_raw, dict)
        else {}
    )
    return ScoreBreakdown(categories=categories)


def _parse_visitor_fingerprint_detail(data: dict[str, Any]) -> VisitorFingerprintDetail:
    summary = _parse_visitor_fingerprint_summary(data)
    components_raw = dict(data.get("components", {}))
    activity_raw = dict(data.get("activity", {}))

    sessions = [
        VisitorFingerprintSessionSummary(
            session_id=str(item["session_id"]),
            decision=_parse_decision(dict(item["decision"])),
            request=_parse_request_context(dict(item["request"])),
            score_breakdown=_parse_score_breakdown(dict(item["score_breakdown"])),
        )
        for item in activity_raw.get("sessions", [])
    ]

    return VisitorFingerprintDetail(
        **summary.__dict__,
        components=VisitorFingerprintComponents(
            vector=[int(value) for value in components_raw.get("vector", [])],
        ),
        activity=VisitorFingerprintActivity(sessions=sessions),
    )


def _parse_organization(data: dict[str, Any]) -> Organization:
    return Organization(
        object=str(data["object"]),
        id=str(data["id"]),
        name=str(data["name"]),
        slug=str(data["slug"]),
        status=str(data["status"]),
        created_at=str(data["created_at"]),
        updated_at=data.get("updated_at"),
    )


def _parse_api_key(data: dict[str, Any]) -> ApiKey:
    return ApiKey(
        client_target=data.get("client_target"),
        allowed_ips=[str(value) for value in data["allowed_ips"]] if data.get("allowed_ips") is not None else None,
        expires_at=data.get("expires_at"),
        object=str(data["object"]),
        id=str(data["id"]),
        type=str(data["type"]),
        name=str(data["name"]),
        environment=str(data["environment"]),
        allowed_origins=[str(value) for value in data.get("allowed_origins", [])]
        if data.get("allowed_origins") is not None
        else None,
        scopes=[str(value) for value in data.get("scopes", [])] if data.get("scopes") is not None else None,
        rate_limit=int(data["rate_limit"]) if isinstance(data.get("rate_limit"), int) else None,
        status=str(data["status"]),
        key_preview=str(data["key_preview"]),
        display_key=data.get("display_key"),
        last_used_at=data.get("last_used_at"),
        created_at=str(data["created_at"]),
        rotated_at=data.get("rotated_at"),
        revoked_at=data.get("revoked_at"),
        grace_expires_at=data.get("grace_expires_at"),
    )


def _parse_issued_api_key(data: dict[str, Any]) -> IssuedApiKey:
    api_key = _parse_api_key(data)
    return IssuedApiKey(**api_key.__dict__, revealed_key=str(data["revealed_key"]))


def _parse_webhook_endpoint(data: dict[str, Any]) -> WebhookEndpoint:
    return WebhookEndpoint(
        object=str(data["object"]),
        id=str(data["id"]),
        name=str(data["name"]),
        url=str(data["url"]),
        status=str(data["status"]),
        event_types=[str(item) for item in data.get("event_types", [])],
        signing_secret=data.get("signing_secret") if isinstance(data.get("signing_secret"), str) else None,
        created_at=str(data["created_at"]),
        updated_at=str(data["updated_at"]),
    )


def _parse_webhook_delivery(data: dict[str, Any]) -> WebhookDelivery:
    return WebhookDelivery(
        object=str(data["object"]),
        id=str(data["id"]),
        event_id=str(data["event_id"]),
        endpoint_id=str(data["endpoint_id"]),
        event_type=str(data["event_type"]),
        status=str(data["status"]),
        attempts=int(data["attempts"]),
        response_status=int(data["response_status"]) if isinstance(data.get("response_status"), int) else None,
        response_body=data.get("response_body")
        if isinstance(data.get("response_body"), str) or data.get("response_body") is None
        else None,
        error=data.get("error") if isinstance(data.get("error"), str) or data.get("error") is None else None,
        created_at=str(data["created_at"]),
        updated_at=str(data["updated_at"]),
    )


def _parse_event_subject(data: dict[str, Any]) -> EventSubject:
    return EventSubject(
        type=str(data["type"]),
        id=str(data["id"]),
    )


def _parse_event(data: dict[str, Any]) -> Event:
    return Event(
        object=str(data["object"]),
        id=str(data["id"]),
        type=str(data["type"]),
        subject=_parse_event_subject(dict(data["subject"])),
        data=dict(data.get("data", {})) if isinstance(data.get("data"), dict) else {},
        webhook_deliveries=[
            _parse_webhook_delivery(dict(item))
            for item in data.get("webhook_deliveries", [])
            if isinstance(item, dict)
        ],
        created_at=str(data["created_at"]),
    )


def _parse_webhook_test(data: dict[str, Any]) -> WebhookTest:
    latest_delivery = data.get("latest_delivery")
    return WebhookTest(
        object=str(data["object"]),
        event_id=str(data["event_id"]),
        delivery_ids=[str(item) for item in data.get("delivery_ids", [])],
        latest_delivery=_parse_webhook_delivery(dict(latest_delivery)) if isinstance(latest_delivery, dict) else None,
    )


def _valid_page(payload: dict[str, Any], cursor: object) -> bool:
    page = payload.get("pagination")
    if not isinstance(payload.get("data"), list) or not isinstance(page, dict):
        return False
    if type(page.get("limit")) is not int or not isinstance(page.get("has_more"), bool):
        return False
    following = page.get("next_cursor")
    return not page["has_more"] or (
        isinstance(following, str) and bool(following.strip()) and following != cursor
    )


def _normalize_list(items: list[Any], pagination: dict[str, Any]) -> ListResult[Any]:
    return ListResult(
        items=items,
        limit=int(pagination["limit"]),
        has_more=bool(pagination["has_more"]),
        next_cursor=pagination.get("next_cursor"),
    )


class _BaseAPI:
    def __init__(self, client: "Foil") -> None:
        self._client = client


def _parse_feedback(data: dict[str, Any]) -> Feedback:
    return Feedback(
        id=data["id"],
        object=data["object"],
        target=data["target"],
        batch_id=data["batch_id"],
        channel=data["channel"],
        created_at=data["created_at"],
        retracted_at=data["retracted_at"],
        label=data.get("label"),
        detection_feedback=data.get("detection_feedback"),
        confidence=data.get("confidence"),
        source=data.get("source"),
        external_id=data.get("external_id"),
        note=data.get("note"),
    )


def _parse_feedback_batch(data: dict[str, Any]) -> FeedbackBatch:
    return FeedbackBatch(
        id=data["id"],
        object=data["object"],
        title=data["title"],
        note=data["note"],
        external_id=data["external_id"],
        channel=data["channel"],
        item_count=data["item_count"],
        active_item_count=data["active_item_count"],
        created_at=data["created_at"],
        retracted_at=data["retracted_at"],
    )


class FeedbackBatchAPI(_BaseAPI):
    def create(self, body: dict[str, Any]) -> FeedbackBatch:
        response = self._client._request_json("POST", "/v1/feedback/batches", body=body)
        return _parse_feedback_batch(response["data"])

    def get(self, batch_id: str) -> FeedbackBatch:
        response = self._client._request_json("GET", f"/v1/feedback/batches/{quote(batch_id, safe='')}")
        return _parse_feedback_batch(response["data"])

    def retract(self, batch_id: str) -> FeedbackBatch:
        response = self._client._request_json("DELETE", f"/v1/feedback/batches/{quote(batch_id, safe='')}")
        return _parse_feedback_batch(response["data"])

    def append(self, batch_id: str, body: dict[str, Any]) -> FeedbackBatch:
        response = self._client._request_json("POST", f"/v1/feedback/batches/{quote(batch_id, safe='')}/items", body=body)
        return _parse_feedback_batch(response["data"])

    def list(
        self,
        *,
        include_retracted: bool | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> ListResult[FeedbackBatch]:
        query = _compact_query({
            "include_retracted": include_retracted,
            "since": since,
            "until": until,
            "limit": limit,
            "cursor": cursor,
        })
        response = self._client._request_json("GET", "/v1/feedback/batches", query=query, list_response=True)
        return _normalize_list(
            [_parse_feedback_batch(row) for row in response["data"]], response["pagination"]
        )


class FeedbackAPI(_BaseAPI):
    def __init__(self, client: "Foil") -> None:
        super().__init__(client)
        self.batches = FeedbackBatchAPI(client)

    def create(self, body: dict[str, Any]) -> Feedback:
        response = self._client._request_json("POST", "/v1/feedback", body=body)
        return _parse_feedback(response["data"])

    def get(self, feedback_id: str) -> Feedback:
        response = self._client._request_json("GET", f"/v1/feedback/{quote(feedback_id, safe='')}")
        return _parse_feedback(response["data"])

    def retract(self, feedback_id: str) -> Feedback:
        response = self._client._request_json("DELETE", f"/v1/feedback/{quote(feedback_id, safe='')}")
        return _parse_feedback(response["data"])

    def list(
        self,
        *,
        session_id: str | None = None,
        client_session_id: str | None = None,
        client_user_id: str | None = None,
        visitor_id: str | None = None,
        batch_id: str | None = None,
        label: str | None = None,
        area: str | None = None,
        assessment: str | None = None,
        include_retracted: bool | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> ListResult[Feedback]:
        query = _compact_query({
            "session_id": session_id,
            "client_session_id": client_session_id,
            "client_user_id": client_user_id,
            "visitor_id": visitor_id,
            "batch_id": batch_id,
            "label": label,
            "area": area,
            "assessment": assessment,
            "include_retracted": include_retracted,
            "since": since,
            "until": until,
            "limit": limit,
            "cursor": cursor,
        })
        response = self._client._request_json("GET", "/v1/feedback", query=query, list_response=True)
        return _normalize_list(
            [_parse_feedback(row) for row in response["data"]], response["pagination"]
        )


class SessionsAPI(_BaseAPI):
    def list(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        verdict: str | None = None,
        search: str | None = None,
        client_user_id: str | None = None,
        client_application_id: str | None = None,
        client_session_id: str | None = None,
    ) -> ListResult[SessionSummary]:
        response = self._client._request_json(
            "GET",
            "/v1/sessions",
            query=_compact_query(
                {
                    "limit": limit,
                    "cursor": cursor,
                    "verdict": verdict,
                    "search": search,
                    "client_user_id": client_user_id,
                    "client_application_id": client_application_id,
                    "client_session_id": client_session_id,
                }
            ),
            list_response=True,
        )
        return _normalize_list(
            [_parse_session_summary(dict(item)) for item in response["data"]],
            dict(response["pagination"]),
        )

    def get(self, session_id: str) -> SessionDetail:
        response = self._client._request_json("GET", f"/v1/sessions/{session_id}")
        return _parse_session_detail(dict(response["data"]))

    def evaluate(
        self,
        session_id: str,
        *,
        wait_for: str | None = None,
        timeout_ms: int | None = None,
        client_user_id: str | None = None,
        client_application_id: str | None = None,
        client_session_id: str | None = None,
    ) -> SessionEvaluation:
        """Return the session with its decision, waiting up to ``timeout_ms`` for it.

        Only the options you pass are sent. Client identifiers passed here are saved
        before the wait starts; clear them with the ``clear_client_*`` methods. The
        HTTP timeout for this call is raised so it outlasts the server's wait. The call
        is not retried automatically.
        """
        response = self._client._request_json(
            "POST",
            f"/v1/sessions/{quote(session_id, safe='')}/evaluate",
            body=_compact_query(
                {
                    "wait_for": wait_for,
                    "timeout_ms": timeout_ms,
                    "client_user_id": client_user_id,
                    "client_application_id": client_application_id,
                    "client_session_id": client_session_id,
                }
            ),
            timeout=_evaluate_timeout(self._client._client.timeout, timeout_ms),
        )
        return _parse_session_evaluation(dict(response["data"]))

    def attach_client_user(self, session_id: str, client_user_id: str) -> SessionDetail:
        response = self._client._request_json(
            "PATCH",
            f"/v1/sessions/{session_id}",
            body={"client_user_id": client_user_id},
        )
        return _parse_session_detail(dict(response["data"]))

    def clear_client_user(self, session_id: str) -> SessionDetail:
        response = self._client._request_json(
            "PATCH",
            f"/v1/sessions/{session_id}",
            body={"client_user_id": None},
        )
        return _parse_session_detail(dict(response["data"]))

    def attach_client_application(self, session_id: str, client_application_id: str) -> SessionDetail:
        response = self._client._request_json(
            "PATCH",
            f"/v1/sessions/{session_id}",
            body={"client_application_id": client_application_id},
        )
        return _parse_session_detail(dict(response["data"]))

    def clear_client_application(self, session_id: str) -> SessionDetail:
        response = self._client._request_json(
            "PATCH",
            f"/v1/sessions/{session_id}",
            body={"client_application_id": None},
        )
        return _parse_session_detail(dict(response["data"]))

    def attach_client_session(self, session_id: str, client_session_id: str) -> SessionDetail:
        response = self._client._request_json(
            "PATCH",
            f"/v1/sessions/{session_id}",
            body={"client_session_id": client_session_id},
        )
        return _parse_session_detail(dict(response["data"]))

    def clear_client_session(self, session_id: str) -> SessionDetail:
        response = self._client._request_json(
            "PATCH",
            f"/v1/sessions/{session_id}",
            body={"client_session_id": None},
        )
        return _parse_session_detail(dict(response["data"]))

    def iter(
        self,
        *,
        limit: int | None = None,
        verdict: str | None = None,
        search: str | None = None,
        client_user_id: str | None = None,
        client_application_id: str | None = None,
        client_session_id: str | None = None,
    ) -> Iterator[SessionSummary]:
        cursor: str | None = None
        while True:
            page = self.list(
                limit=limit,
                cursor=cursor,
                verdict=verdict,
                search=search,
                client_user_id=client_user_id,
                client_application_id=client_application_id,
                client_session_id=client_session_id,
            )
            for item in page.items:
                yield item
            if not page.has_more or not page.next_cursor:
                break
            cursor = page.next_cursor


class FingerprintsAPI(_BaseAPI):
    def list(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        search: str | None = None,
        sort: str | None = None,
    ) -> ListResult[VisitorFingerprintSummary]:
        response = self._client._request_json(
            "GET",
            "/v1/fingerprints",
            query=_compact_query(
                {
                    "limit": limit,
                    "cursor": cursor,
                    "search": search,
                    "sort": sort,
                }
            ),
            list_response=True,
        )
        return _normalize_list(
            [_parse_visitor_fingerprint_summary(dict(item)) for item in response["data"]],
            dict(response["pagination"]),
        )

    def get(self, visitor_id: str) -> VisitorFingerprintDetail:
        response = self._client._request_json("GET", f"/v1/fingerprints/{visitor_id}")
        return _parse_visitor_fingerprint_detail(dict(response["data"]))

    def iter(
        self,
        *,
        limit: int | None = None,
        search: str | None = None,
        sort: str | None = None,
    ) -> Iterator[VisitorFingerprintSummary]:
        cursor: str | None = None
        while True:
            page = self.list(limit=limit, cursor=cursor, search=search, sort=sort)
            for item in page.items:
                yield item
            if not page.has_more or not page.next_cursor:
                break
            cursor = page.next_cursor


class ApiKeysAPI(_BaseAPI):
    def create(
        self,
        organization_id: str,
        *,
        name: str,
        type: str | None = None,
        environment: str | None = None,
        client_target: str | None = None,
        allowed_origins: list[str] | None = None,
        scopes: list[str] | None = None,
        allowed_ips: list[str] | None = None,
        expires_at: str | None = None,
    ) -> IssuedApiKey:
        """Create an API key.

        ``allowed_ips`` and ``expires_at`` apply to secret keys only. ``allowed_ips`` takes up to 100 IP
        addresses or CIDR ranges, and ``expires_at`` a future RFC 3339 time with a time zone.
        """
        response = self._client._request_json(
            "POST",
            f"/v1/organizations/{organization_id}/api-keys",
            body=_compact_query(
                {
                    "name": name,
                    "type": type,
                    "environment": environment,
                    "client_target": client_target,
                    "allowed_origins": allowed_origins,
                    "scopes": scopes,
                    "allowed_ips": allowed_ips,
                    "expires_at": expires_at,
                }
            ),
        )
        return _parse_issued_api_key(dict(response["data"]))

    def list(
        self,
        organization_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> ListResult[ApiKey]:
        response = self._client._request_json(
            "GET",
            f"/v1/organizations/{organization_id}/api-keys",
            query=_compact_query({"limit": limit, "cursor": cursor}),
            list_response=True,
        )
        return _normalize_list(
            [_parse_api_key(dict(item)) for item in response["data"]],
            dict(response["pagination"]),
        )

    def update(
        self,
        organization_id: str,
        key_id: str,
        *,
        name: str | None = None,
        allowed_origins: list[str] | None = None,
        scopes: list[str] | None = None,
        allowed_ips: list[str] | None = None,
        expires_at: str | None = None,
    ) -> ApiKey:
        """Update an API key. Arguments left as ``None`` are unchanged.

        Pass ``allowed_ips=[]`` to let a secret key work from any address. Use :meth:`clear_expires_at`
        to remove its expiry.
        """
        response = self._client._request_json(
            "PATCH",
            f"/v1/organizations/{organization_id}/api-keys/{key_id}",
            body=_compact_query(
                {
                    "name": name,
                    "allowed_origins": allowed_origins,
                    "scopes": scopes,
                    "allowed_ips": allowed_ips,
                    "expires_at": expires_at,
                }
            ),
        )
        return _parse_api_key(dict(response["data"]))

    def clear_expires_at(self, organization_id: str, key_id: str) -> ApiKey:
        """Remove a secret key's expiry."""
        response = self._client._request_json(
            "PATCH",
            f"/v1/organizations/{organization_id}/api-keys/{key_id}",
            body={"expires_at": None},
        )
        return _parse_api_key(dict(response["data"]))

    def revoke(self, organization_id: str, key_id: str) -> ApiKey:
        response = self._client._request_json(
            "DELETE",
            f"/v1/organizations/{organization_id}/api-keys/{key_id}",
        )
        return _parse_api_key(dict(response["data"]))

    def rotate(self, organization_id: str, key_id: str) -> IssuedApiKey:
        response = self._client._request_json(
            "POST",
            f"/v1/organizations/{organization_id}/api-keys/{key_id}/rotations",
        )
        return _parse_issued_api_key(dict(response["data"]))


class OrganizationsAPI(_BaseAPI):
    def __init__(self, client: "Foil") -> None:
        super().__init__(client)
        self.api_keys = ApiKeysAPI(client)

    def create(self, *, name: str, slug: str) -> Organization:
        response = self._client._request_json(
            "POST",
            "/v1/organizations",
            body={"name": name, "slug": slug},
        )
        return _parse_organization(dict(response["data"]))

    def get(self, organization_id: str) -> Organization:
        response = self._client._request_json("GET", f"/v1/organizations/{organization_id}")
        return _parse_organization(dict(response["data"]))

    def update(
        self,
        organization_id: str,
        *,
        name: str | None = None,
        status: str | None = None,
    ) -> Organization:
        response = self._client._request_json(
            "PATCH",
            f"/v1/organizations/{organization_id}",
            body=_compact_query({"name": name, "status": status}),
        )
        return _parse_organization(dict(response["data"]))


class WebhooksAPI(_BaseAPI):
    def list_endpoints(self, organization_id: str) -> ListResult[WebhookEndpoint]:
        response = self._client._request_json("GET", f"/v1/organizations/{organization_id}/webhooks/endpoints", list_response=True)
        return _normalize_list(
            [_parse_webhook_endpoint(dict(item)) for item in response["data"]],
            dict(response["pagination"]),
        )

    def create_endpoint(
        self,
        organization_id: str,
        *,
        name: str,
        url: str,
        event_types: list[str],
    ) -> WebhookEndpoint:
        response = self._client._request_json(
            "POST",
            f"/v1/organizations/{organization_id}/webhooks/endpoints",
            body={"name": name, "url": url, "event_types": event_types},
        )
        return _parse_webhook_endpoint(dict(response["data"]))

    def update_endpoint(self, organization_id: str, endpoint_id: str, **body: Any) -> WebhookEndpoint:
        response = self._client._request_json(
            "PATCH",
            f"/v1/organizations/{organization_id}/webhooks/endpoints/{endpoint_id}",
            body=body,
        )
        return _parse_webhook_endpoint(dict(response["data"]))

    def disable_endpoint(self, organization_id: str, endpoint_id: str) -> WebhookEndpoint:
        response = self._client._request_json(
            "DELETE",
            f"/v1/organizations/{organization_id}/webhooks/endpoints/{endpoint_id}",
        )
        return _parse_webhook_endpoint(dict(response["data"]))

    def rotate_secret(self, organization_id: str, endpoint_id: str) -> WebhookEndpoint:
        response = self._client._request_json(
            "POST",
            f"/v1/organizations/{organization_id}/webhooks/endpoints/{endpoint_id}/rotations",
        )
        return _parse_webhook_endpoint(dict(response["data"]))

    def send_test(self, organization_id: str, endpoint_id: str) -> WebhookTest:
        response = self._client._request_json(
            "POST",
            f"/v1/organizations/{organization_id}/webhooks/endpoints/{endpoint_id}/test",
        )
        return _parse_webhook_test(dict(response["data"]))

    def list_events(
        self,
        organization_id: str,
        *,
        endpoint_id: str | None = None,
        type: str | None = None,
        limit: int | None = None,
    ) -> ListResult[Event]:
        response = self._client._request_json(
            "GET",
            f"/v1/organizations/{organization_id}/events",
            query=_compact_query({"endpoint_id": endpoint_id, "type": type, "limit": limit}),
            list_response=True,
        )
        return _normalize_list(
            [_parse_event(dict(item)) for item in response["data"]],
            dict(response["pagination"]),
        )

    def retrieve_event(self, organization_id: str, event_id: str) -> Event:
        response = self._client._request_json("GET", f"/v1/organizations/{organization_id}/events/{event_id}")
        return _parse_event(dict(response["data"]))


class Foil:
    def __init__(
        self,
        *,
        secret_key: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        user_agent: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        resolved_secret = secret_key or os.getenv("FOIL_SECRET_KEY")
        headers = {
            "Accept": "application/json",
            "X-Foil-Client": SDK_CLIENT_HEADER,
        }
        if user_agent:
            headers["User-Agent"] = user_agent

        self._secret_key = resolved_secret
        self._client = httpx.Client(
            base_url=base_url or DEFAULT_BASE_URL,
            timeout=timeout,
            transport=transport,
            headers=headers,
        )
        self.feedback = FeedbackAPI(self)
        self.sessions = SessionsAPI(self)
        self.fingerprints = FingerprintsAPI(self)
        self.organizations = OrganizationsAPI(self)
        self.webhooks = WebhooksAPI(self)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "Foil":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        expect_content: bool = True,
        list_response: bool = False,
        timeout: httpx.Timeout | Any = httpx.USE_CLIENT_DEFAULT,
    ) -> dict[str, Any]:
        if not self._secret_key:
            raise FoilConfigurationError(
                "Missing Foil secret key. Pass secret_key explicitly or set FOIL_SECRET_KEY."
            )
        headers = {"Authorization": f"Bearer {self._secret_key}"}
        response = self._client.request(
            method,
            path,
            params=query,
            json=body,
            headers=headers,
            timeout=timeout,
        )
        request_id = response.headers.get("x-request-id")

        if response.status_code >= 400:
            retry_after = _parse_retry_after(response.headers.get("retry-after"))
            payload: dict[str, Any]
            try:
                parsed = response.json()
                payload = parsed if isinstance(parsed, dict) else {}
            except ValueError:
                payload = {}

            if isinstance(payload.get("error"), dict):
                error = payload["error"]
                details = error.get("details")
                fields = details.get("fields") if isinstance(details, dict) else None
                raise FoilApiError(
                    status=response.status_code,
                    code=str(error.get("code", "request.failed")),
                    message=str(error.get("message", response.text or response.reason_phrase)),
                    request_id=request_id or error.get("request_id"),
                    field_errors=fields if isinstance(fields, list) else [],
                    docs_url=error.get("docs_url"),
                    body=payload,
                    retry_after=retry_after,
                )

            raise FoilApiError(
                status=response.status_code,
                code="request.failed",
                message=response.text or response.reason_phrase,
                request_id=request_id,
                body=payload,
                retry_after=retry_after,
            )

        if not expect_content:
            return {}
        try:
            result = response.json()
        except ValueError:
            result = None
        if (not isinstance(result, dict) or result.get("data") is None
                or (list_response and not _valid_page(result, (query or {}).get("cursor")))):
            raise FoilApiError(
                status=response.status_code,
                code="response.invalid_json",
                message="Foil API returned an invalid response envelope.",
                request_id=request_id,
            )
        return result
