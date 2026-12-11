# Sealed Token Specification

Foil sealed tokens are encrypted server handoff payloads returned by `Foil.getSession()`.

This document is the language-agnostic contract for verifying those tokens in public server SDKs.

## Overview

- Input: a base64-encoded sealed token string
- Output: a JSON payload describing the verified Foil session decision for the current action
- Confidentiality and integrity: AES-256-GCM
- Compression: zlib deflate/inflate

## Payload formats

After base64 decoding, use the first byte to select the token version. Reject
any version other than `0x01` or `0x02`.

### Version `0x01`

The legacy single-recipient byte layout is:

- `version` - 1 byte
- `nonce` - 12 bytes
- `ciphertext` - variable length
- `tag` - 16 bytes

### Version `0x02`

The multi-recipient envelope used for independently issued and rotating secret
keys has this byte layout:

- `version` - 1 byte (`0x02`)
- `recipient_count` - unsigned 16-bit big-endian integer, 1 through 256
- `payload_nonce` - 12 bytes
- `payload_ciphertext_length` - unsigned 32-bit big-endian integer
- `payload_ciphertext` - zlib-compressed JSON encrypted with a random 32-byte content key
- `payload_tag` - 16 bytes
- one fixed-size recipient entry per recipient:
  - `recipient_id` - `sha256(UTF8(normalized_secret) || 0x00 || UTF8("sealed-results-recipient-id"))`; `0x00` is one NUL byte, and this domain-separated identifier must never expose `normalized_secret`
  - `wrap_nonce` - 12 bytes
  - `wrapped_content_key` - 32 bytes
  - `wrap_tag` - 16 bytes

The payload cipher authenticates
`UTF8("foil-sealed-results-v2") || 0x00 || UTF8("payload") || 0x00 || header || ordered_recipient_ids`
as AAD, where each `0x00` is one NUL byte. This binds the complete recipient
set to the payload. Each content-key wrapper uses the existing derived token key
and authenticates
`UTF8("foil-sealed-results-v2") || 0x00 || UTF8("recipient") || 0x00 || recipient_id`
as AAD.

## Secret normalization

The verifier accepts either:

- a plaintext Foil secret key, such as `sk_live_...`
- or the corresponding lowercase SHA-256 hex digest

Normalization rules:

- If the supplied secret matches `/^[0-9a-f]{64}$/i`, treat it as the secret hash and lowercase it
- Otherwise compute the SHA-256 hex digest of the supplied secret key

## Key derivation

Derive the AES key as:

- `sha256(UTF8(normalized_secret) || 0x00 || UTF8("sealed-results"))`, where `0x00` is one NUL byte

Use the raw 32-byte digest as the AES-256-GCM key.

## Verification steps

1. Base64 decode the token.
2. Parse the version byte.
3. Normalize the caller's secret material and derive the AES-256-GCM token key.
4. For version `0x01`:
   - parse the 12-byte nonce, ciphertext, and 16-byte authentication tag
   - decrypt the ciphertext with the derived token key, parsed nonce, and tag
5. For version `0x02`:
   - parse and bounds-check the header, payload ciphertext, payload tag, and exactly `recipient_count` fixed-size recipient entries
   - compute the caller's `recipient_id` and select its matching entry; reject the token if no entry matches
   - build the wrapper AAD from the fixed prefix, NUL separators, and matching `recipient_id`
   - decrypt `wrapped_content_key` with the derived token key, matching `wrap_nonce`, `wrap_tag`, and wrapper AAD
   - concatenate every recipient entry's `recipient_id` in encoded order and build the payload AAD from the fixed prefix, NUL separators, encoded header, and ordered IDs
   - decrypt `payload_ciphertext` with the unwrapped 32-byte content key, `payload_nonce`, `payload_tag`, and payload AAD
6. Inflate the decrypted payload bytes with zlib.
7. Parse the inflated UTF-8 JSON payload.

Any failure in decoding, parsing, authentication, decompression, or JSON parsing must be treated as verification failure.

## Payload shape

The decrypted JSON payload currently includes:

- `object`
- `session_id`
- `decision`
- `request`
- `visitor_fingerprint`
- `signals`
- `score_breakdown`
- `attribution`
- `embed`

The payload is aligned to the same public vocabulary as the Sessions API:

- `decision`
  - `event_id`
  - `verdict` (deprecated; absent for split-only organizations)
  - `risk_score` (deprecated; absent for split-only organizations)
  - `phase`
  - `is_provisional`
  - `manipulation` (deprecated; absent for split-only organizations)
  - `automation`: `null`, or an `AutomationScore` object from `openapi.json` with `verdict` and `score`
  - `anomaly`: `null`, or an `AnomalyScore` object from `openapi.json` with `level`, `score`, `device` and `network`. Its sides carry no `reasons` in the token.
  - Split-only organizations, which use only the automation and anomaly scores and include every organization created after this change, always receive `automation` and `anomaly` and never `verdict`, `risk_score` or `manipulation`. Other organizations always receive the legacy fields, and receive `automation` and `anomaly` only when split scores are enabled for them. SDKs must treat `verdict`, `risk_score` and `manipulation` as optional.
  - `evaluation_duration_ms`
  - `evaluated_at`
- `request`
  - `url`
  - `user_agent`
  - `ip_address`
  - `screen_size`
  - `is_touch_capable`
- `visitor_fingerprint`
  - `object`
  - `id`
  - `confidence`
  - `identified_at`
- `signals[]`: empty unless raw signal access is enabled for the organization
  - `signal`: the signal's public name, the same value as `signal` in the session detail's `signals_fired`
  - `id`: deprecated, kept for compatibility; match on `signal`
  - `category`
  - `confidence`
  - `score`
- `score_breakdown`
  - `categories`
- `attribution`
  - `bot`: `null`, or a `SessionAttribution` object from `openapi.json`, the same object as `attribution` in the session detail and `attribution.bot` in the `session.result.persisted` webhook
    - `labels[]`: `kind`, `value`, `label`, `confidence`
    - `behaviors[]`: `channel`, `value`, `label`, `confidence`

Every score and confidence in the payload is an integer from `0` to `100`: `decision.risk_score`, `decision.automation.score`, `decision.anomaly.score` and its sides' scores, `visitor_fingerprint.confidence`, `signals[].score`, `score_breakdown.categories`, and the attribution confidences. Tokens issued before November 2026 carried attribution confidence as a number from `0` to `1` and had no `label` strings.

Public SDKs should treat the payload as forward-compatible:

- preserve unknown fields
- do not require fields beyond the documented stable surface

## Fixtures

Golden vectors live under `fixtures/sealed-token/`:

- `vector.v1.json`: a version `0x01` token with a human verdict
- `vector.v2.json`: a version `0x02` token for two recipients, with a human verdict and no attribution
- `vector.v2.bot.json`: a version `0x02` token with a bot verdict, automation and anomaly scores, attribution labels and behaviors

Every language SDK must verify the shared vectors successfully and reject the invalid vectors it ships with. An SDK that types the payload must parse `vector.v2.bot.json` into its attribution type and read the confidences as integers.
