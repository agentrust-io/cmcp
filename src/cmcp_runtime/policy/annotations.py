"""
Cedar policy annotation extraction.

Cedar has no first-class "advice" construct: annotations (``@key("value")``)
attached to a policy are the supported way to carry structured metadata such
as HITL escalation instructions. cedarpy reports which policies determined a
decision as implicit ids (``diagnostics.reasons``: ``policy0``, ``policy1``,
... in source order), so the annotations are read back from the same policy
text, keyed by those ids.

They are read with Cedar's own parser (``cedarpy.policies_to_json_str``), so
every form Cedar accepts is read as Cedar reads it: a valueless annotation
(``@advisory``, value ``""``), string escapes, and comments.
"""

from __future__ import annotations

import json
import logging

import cedarpy

logger = logging.getLogger(__name__)


def parse_policy_annotations(policy_text: str) -> dict[str, dict[str, str]]:
    """
    Map implicit Cedar policy ids to their annotations.

    Returns ``{"policy0": {"reason": "...", ...}, "policy2": {...}}``; policies
    without annotations are omitted, and a valueless annotation maps to ``""``.
    Text Cedar cannot parse has no annotations: every call against it is
    denied by the backend anyway.
    """
    try:
        policies = json.loads(cedarpy.policies_to_json_str(policy_text))["staticPolicies"]
    except Exception as exc:  # cedarpy raises ValueError on invalid text
        logger.warning("Cedar policy annotations could not be read: %s", exc)
        return {}
    annotations: dict[str, dict[str, str]] = {}
    for policy_id, policy in policies.items():
        found = policy.get("annotations") or {}
        if found:
            annotations[policy_id] = {key: value or "" for key, value in found.items()}
    return annotations
