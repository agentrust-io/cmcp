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
from collections import defaultdict
from typing import Any

import cedarpy

from cmcp_runtime.errors import ConfigError
from cmcp_runtime.policy.cedar import EVALUATION_ERROR

logger = logging.getLogger(__name__)


def _static_policies(policy_text: str) -> dict[str, Any]:
    """Cedar's own parse of the text, by implicit id. Raises ValueError (from
    cedarpy) on text it cannot parse."""
    policies: dict[str, Any] = json.loads(
        cedarpy.policies_to_json_str(policy_text))["staticPolicies"]
    return policies


def parse_policy_annotations(policy_text: str) -> dict[str, dict[str, str]]:
    """
    Map implicit Cedar policy ids to their annotations.

    Returns ``{"policy0": {"reason": "...", ...}, "policy2": {...}}``; policies
    without annotations are omitted, and a valueless annotation maps to ``""``.
    Text Cedar cannot parse has no annotations: every call against it is
    denied by the backend anyway.
    """
    try:
        policies = _static_policies(policy_text)
    except Exception as exc:  # cedarpy raises ValueError on invalid text
        logger.warning("Cedar policy annotations could not be read: %s", exc)
        return {}
    annotations: dict[str, dict[str, str]] = {}
    for policy_id, policy in policies.items():
        found = policy.get("annotations") or {}
        if found:
            annotations[policy_id] = {key: value or "" for key, value in found.items()}
    return annotations


def policy_names(policy_text: str) -> dict[str, str]:
    """
    Each policy's name as the audit's policy_rule_matched records it, by
    implicit id: its ``@id``, or the implicit id when it has none (or an empty
    one).

    Raises ConfigError when two policies would have one name, an ``@id`` used
    twice or equal to the implicit id of a policy without one, since the record
    could then not say which of them decided; and when an ``@id`` starts as an
    evaluation error does (cedar.EVALUATION_ERROR), since the record could then
    not tell that policy from the error. Text Cedar cannot parse has no
    names, as it has no annotations.
    """
    try:
        policies = _static_policies(policy_text)
    except Exception:  # unparseable: Cedar denies every call, as for annotations
        return {}
    names = {
        policy_id: (policy.get("annotations") or {}).get("id") or policy_id
        for policy_id, policy in policies.items()
    }
    holders: defaultdict[str, list[str]] = defaultdict(list)
    for policy_id, name in names.items():
        holders[name].append(policy_id)
    clashes = sorted((name, ids) for name, ids in holders.items() if len(ids) > 1)
    if clashes:
        raise ConfigError(
            "Cedar policies share a name, so the audit could not say which decided: "
            + "; ".join(f"{name!r} names {', '.join(sorted(ids, key=lambda i: (len(i), i)))}" for name, ids in clashes)
            + " (policyN is the Nth policy, from 0, across the bundle's .cedar files in "
            "name order); give each a distinct @id"
        )
    reserved = sorted(name for name in names.values() if name.startswith(EVALUATION_ERROR))
    if reserved:
        raise ConfigError(
            f"Cedar policy @id {', '.join(map(repr, reserved))} starts with {EVALUATION_ERROR!r}, "
            "which policy_rule_matched reserves for evaluation errors; rename it"
        )
    return names
