from __future__ import annotations

import hashlib
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, Iterable

from .command_engine import CommandExecutor, CommandPolicyError, SAFE_PROFILES, normalize_target, redact_output


PHASES = ("RECON", "ANALYSIS", "VERIFICATION", "EXPLOITATION", "CONFIRMATION")
FORBIDDEN_FLAGS = {
    "credential_attack", "password_spray", "brute_force", "data_exfiltration",
    "persistence", "stealth", "destructive", "denial_of_service",
}


@dataclass(frozen=True)
class AgentAction:
    phase: str
    target: str
    profile: str
    purpose: str
    rationale: str
    safe_validation: bool = False
    risk_flags: tuple[str, ...] = ()
    chain_id: str = ""
    action_id: str = field(default_factory=lambda: uuid.uuid4().hex)

    @classmethod
    def from_dict(cls, payload: dict) -> "AgentAction":
        if not isinstance(payload, dict):
            raise ValueError("Agent action must be an object.")
        phase = str(payload.get("phase", "")).upper()
        if phase not in PHASES:
            raise ValueError("Unknown assessment phase.")
        target = str(payload.get("target", "")).strip()
        profile = str(payload.get("profile", "")).strip()
        purpose = str(payload.get("purpose", "")).strip()[:300]
        rationale = str(payload.get("rationale", "")).strip()[:1000]
        if not target or not profile or not purpose:
            raise ValueError("An assessment action needs a target, reviewed profile, and purpose.")
        flags = payload.get("risk_flags", [])
        if not isinstance(flags, list):
            raise ValueError("Risk flags must be a list.")
        return cls(
            phase=phase,
            target=target,
            profile=profile,
            purpose=purpose,
            rationale=rationale,
            safe_validation=payload.get("safe_validation") is True,
            risk_flags=tuple(str(item).lower() for item in flags[:20]),
            chain_id=str(payload.get("chain_id", ""))[:80],
            action_id=str(payload.get("action_id") or uuid.uuid4().hex)[:80],
        )


def validate_ai_action_plan(payload: dict, exact_target: str, max_actions: int = 8) -> list[AgentAction]:
    """Validate an AI-proposed plan against fixed profiles and one exact scoped target."""
    if not isinstance(payload, dict) or not isinstance(payload.get("actions"), list):
        raise ValueError("AI plan must be a JSON object containing an actions list.")
    _host, expected_origin = normalize_target(exact_target)
    allowed_phases = {"RECON", "ANALYSIS", "VERIFICATION", "CONFIRMATION"}
    allowed_profiles = set(SAFE_PROFILES) - {"searchsploit-reference"}
    approved = []
    for item in payload["actions"][:max(1, min(int(max_actions), 8))]:
        action = AgentAction.from_dict(item)
        if action.phase not in allowed_phases:
            continue
        if action.profile not in allowed_profiles:
            continue
        _target_host, action_origin = normalize_target(action.target)
        if action_origin != expected_origin:
            continue
        # Model output never supplies executable text or arbitrary arguments.
        approved.append(AgentAction(
            phase=action.phase,
            target=expected_origin,
            profile=action.profile,
            purpose=action.purpose,
            rationale=action.rationale,
            safe_validation=False,
            risk_flags=(),
            chain_id=action.chain_id,
            action_id=action.action_id,
        ))
    if not approved:
        raise ValueError("The AI plan contained no valid steps for this exact target and the reviewed profile list.")
    return approved


class SessionReferenceBank:
    """Session-wide auth-context references; secret values are never accepted or stored."""

    def __init__(self):
        self._items: dict[str, dict] = {}

    def add_reference(self, label: str, provider: str, opaque_reference: str) -> dict:
        label = str(label or "").strip()[:100]
        provider = str(provider or "").strip()[:60]
        reference = str(opaque_reference or "").strip()
        if not label or not provider or not re.fullmatch(r"[A-Za-z0-9._:-]{8,160}", reference):
            raise ValueError("Store a label, provider, and opaque session reference—not a password, cookie, token, or key.")
        row = {
            "id": uuid.uuid4().hex,
            "label": label,
            "provider": provider,
            "reference": reference,
            "created_at": time.time(),
        }
        self._items[row["id"]] = row
        return {key: value for key, value in row.items() if key != "reference"} | {"reference_available": True}

    def list_references(self) -> list[dict]:
        return [
            {key: value for key, value in item.items() if key != "reference"} | {"reference_available": True}
            for item in self._items.values()
        ]

    def resolve_reference(self, reference_id: str) -> str | None:
        item = self._items.get(str(reference_id))
        return str(item["reference"]) if item else None

    def clear(self) -> None:
        self._items.clear()


class AssessmentAgentLoop:
    """Bounded action controller for AI-proposed, user-approved assessment steps.

    The model may propose actions, but it cannot supply a shell command. Each
    action must map to a reviewed CommandExecutor profile, pass scope checks,
    and receive a user decision. The EXPLOITATION phase accepts only explicitly
    marked non-destructive validation actions.
    """

    def __init__(self, executor: CommandExecutor | None = None, max_iterations: int = 8, max_actions_per_target: int = 3):
        self.executor = executor or CommandExecutor()
        self.max_iterations = max(1, min(int(max_iterations), 12))
        self.max_actions_per_target = max(1, min(int(max_actions_per_target), 5))
        self.references = SessionReferenceBank()

    @staticmethod
    def _fingerprint(action: AgentAction) -> str:
        value = "|".join((
            action.phase, action.target.lower(), action.profile,
            re.sub(r"\s+", " ", action.purpose.lower()),
        ))
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def run(
        self,
        actions: Iterable[AgentAction | dict],
        *,
        approval_callback: Callable[[AgentAction], str],
        scope_check: Callable[[str], bool],
    ) -> dict:
        results: list[dict] = []
        seen: set[str] = set()
        target_counts: dict[str, int] = {}
        artifact_context: list[dict] = []
        completed_chains: dict[str, list[str]] = {}
        last_phase_index = -1
        iterations = 0
        stopped_reason = ""

        for raw_action in actions:
            if iterations >= self.max_iterations:
                stopped_reason = "iteration_limit"
                break
            action = raw_action if isinstance(raw_action, AgentAction) else AgentAction.from_dict(raw_action)
            phase_index = PHASES.index(action.phase)
            if phase_index < last_phase_index:
                results.append({"action_id": action.action_id, "status": "rejected", "reason": "Assessment phases cannot move backwards."})
                continue
            last_phase_index = phase_index
            if set(action.risk_flags) & FORBIDDEN_FLAGS:
                results.append({"action_id": action.action_id, "status": "rejected", "reason": "This action requests a prohibited activity."})
                continue
            if action.phase == "EXPLOITATION" and action.safe_validation is not True:
                results.append({"action_id": action.action_id, "status": "rejected", "reason": "The exploitation phase is limited to explicitly marked non-destructive validation."})
                continue
            fingerprint = self._fingerprint(action)
            if fingerprint in seen:
                results.append({"action_id": action.action_id, "status": "skipped_duplicate", "reason": "This assessment approach was already attempted."})
                continue
            seen.add(fingerprint)
            target_key = action.target.lower()
            target_counts[target_key] = target_counts.get(target_key, 0) + 1
            if target_counts[target_key] > self.max_actions_per_target:
                results.append({"action_id": action.action_id, "status": "rate_limited", "reason": "Per-target action budget reached; stop and review before continuing."})
                stopped_reason = "rate_limit"
                break

            # A fresh approval decision is requested for every step. An exact
            # profile may have an explicit saved Always Allow decision, but
            # the executor still revalidates scope on every execution.
            decision = approval_callback(action)
            if decision not in {"allow_once", "always_allow", "deny"}:
                decision = "deny"
            if decision == "deny":
                results.append({"action_id": action.action_id, "phase": action.phase, "status": "denied"})
                continue
            try:
                iterations += 1
                result = self.executor.execute(
                    action.profile,
                    action.target,
                    approval=decision,
                    scope_check=scope_check,
                ).to_dict()
            except (CommandPolicyError, RuntimeError, OSError) as exc:
                result = {"status": "blocked", "output": "", "error": str(exc)}
            result["action_id"] = action.action_id
            result["phase"] = action.phase
            result["purpose"] = action.purpose
            result["rationale"] = action.rationale
            result["prior_artifact_count"] = len(artifact_context)
            results.append(result)

            output = redact_output(str(result.get("output", "")))[:3000]
            artifact = {
                "action_id": action.action_id,
                "phase": action.phase,
                "target": action.target,
                "purpose": action.purpose,
                "status": result.get("status", "unknown"),
                "evidence_excerpt": output,
            }
            artifact_context.append(artifact)
            if action.chain_id:
                completed_chains.setdefault(action.chain_id, []).append(action.action_id)
            if result.get("status") in {"timed_out", "rate_limited"}:
                stopped_reason = str(result.get("status"))
                break

        return {
            "status": "stopped" if stopped_reason else "completed",
            "stopped_reason": stopped_reason,
            "iterations": iterations,
            "iteration_limit": self.max_iterations,
            "results": results,
            "artifact_context": artifact_context[-12:],
            "attack_chains": [
                {"chain_id": key, "action_ids": value}
                for key, value in completed_chains.items()
            ],
            "note": "AI-proposed actions are untrusted. Only user-approved, in-scope safe profiles execute; output is evidence, not automatic proof of a vulnerability.",
        }
