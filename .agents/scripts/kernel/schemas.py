"""Python 3.9-compatible TypedDict schemas for hook, audit, and model-registry payloads."""

from __future__ import annotations

from typing import Any, Literal, TypedDict


class ToolCallPayload(TypedDict, total=False):
    name: str
    args: dict[str, Any]


class HookEventPayload(TypedDict, total=False):
    toolCall: ToolCallPayload
    lastUserInput: str
    conversationId: str
    rootConversationId: str
    parentConversationId: str
    stepIdx: Any
    modelName: str
    workspacePaths: list[str]
    invocationNum: Any
    artifactDirectoryPath: str
    transcriptPath: str
    toolResponse: Any


class PreToolDecision(TypedDict, total=False):
    decision: Literal["allow", "deny"]
    reason: str
    updatedInput: dict[str, Any]
    overwrite: dict[str, Any]


class PostToolDecision(TypedDict, total=False):
    overwriteResult: str


class StopDecision(TypedDict, total=False):
    decision: Literal["stop", "continue", "block"]
    reason: str


class PreInvocationDecision(TypedDict, total=False):
    injectSteps: list[dict[str, Any]]
    terminationBehavior: str


class AuditEntryRecord(TypedDict, total=False):
    ts: str
    conv_id: str
    step_idx: Any
    category: str
    tool: str
    target: str
    gate_id: str
    model: str
    summary: str
    status: str
    sha256_before: str | None
    sha256_after: str | None
    bytes_after: int | None
    mutated: bool | None
    git_head: str | None


class ModelSlotSpec(TypedDict, total=False):
    default: str
    allowed: list[str]
    api_model: str
    fallback_api_model: str
    pinned_family: str
    ring: int
    role: str


class ModelRegistryPayload(TypedDict, total=False):
    schema_version: int
    updated_at: str
    verified_catalog_models: list[str]
    slots: dict[str, ModelSlotSpec]
    auto_inherit_slots: list[str]
    worker_inherit_slots: list[str]
    explicit_flag_inherit_slots: list[str]
    runtime_model_aliases: dict[str, str]
    banned_legacy_patterns: list[str]
