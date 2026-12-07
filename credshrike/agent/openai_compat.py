"""OpenAI-compatible client adapter.

Presents the Anthropic Messages-API surface the AgentLoop already
consumes (``client.messages.create/stream`` returning content blocks,
stop_reason, usage) on top of an OpenAI chat-completions wire protocol
client — so Ollama, vLLM, LM Studio, OpenRouter, OpenAI itself or any
``/v1/chat/completions`` endpoint works with zero changes above this
adapter.

Conversion summary (Anthropic → OpenAI):
    system=            → a leading {"role": "system"} message (string or
                         content blocks flattened; cache_control dropped)
    tools=[{name, description, input_schema}]
                       → [{"type": "function", "function": {..., parameters}}]
    user content str   → {"role": "user", "content": str}
    assistant text + tool_use blocks
                       → {"role": "assistant", "content", "tool_calls": [...]}
    tool_result blocks → {"role": "tool", "tool_call_id", "content"}
    thinking=          → ignored (Anthropic-specific; not forwarded)
    streaming          → raw stream=True with delta accumulation; the final
                         message is assembled from the accumulated chunks

Response mapping back: choices[0].message → content blocks (text +
tool_use with parsed JSON arguments), finish_reason → stop_reason
(tool_calls → tool_use, length → max_tokens), usage.prompt/completion_
tokens → input/output_tokens. Streaming usage is only reported when the
server includes it in the final chunk (not requested — several
compatible servers reject stream_options); non-streaming calls always
report it.
"""
from __future__ import annotations

import json
from types import SimpleNamespace as NS
from typing import Any, Optional

_STOP_MAP = {"tool_calls": "tool_use", "stop": "end_turn",
             "length": "max_tokens", "content_filter": "end_turn"}


# --------------------------------------------------------------------------- #
# request conversion
# --------------------------------------------------------------------------- #
def _system_to_message(system) -> Optional[dict]:
    if system is None:
        return None
    if isinstance(system, str):
        return {"role": "system", "content": system}
    # content-block list (prompt caching): flatten text, drop cache_control
    parts = []
    for block in system:
        if isinstance(block, dict):
            parts.append(str(block.get("text", "")))
        else:
            parts.append(getattr(block, "text", ""))
    return {"role": "system", "content": "\n".join(p for p in parts if p)}


def _tools_to_openai(tools) -> list[dict]:
    out = []
    for tool in tools or []:
        if not isinstance(tool, dict) or "name" not in tool:
            continue
        out.append({"type": "function",
                    "function": {"name": tool["name"],
                                 "description": tool.get("description", ""),
                                 "parameters": tool.get("input_schema",
                                                        {"type": "object"})}})
    return out


def _content_text(content) -> str:
    if isinstance(content, str):
        return content
    parts = []
    for block in content or []:
        if isinstance(block, dict):
            if block.get("type") == "text":
                parts.append(block.get("text", ""))
        else:
            parts.append(getattr(block, "text", ""))
    return "\n".join(p for p in parts if p)


def _messages_to_openai(messages) -> list[dict]:
    out: list[dict] = []
    for msg in messages or []:
        role = msg.get("role")
        content = msg.get("content")
        if role == "user":
            out.append({"role": "user", "content": _content_text(content)})
            continue
        if role == "assistant":
            oai: dict = {"role": "assistant"}
            text = _content_text(content)
            tool_calls = []
            for block in content if isinstance(content, list) else []:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    tool_calls.append({
                        "id": block.get("id", "call_0"),
                        "type": "function",
                        "function": {"name": block.get("name", ""),
                                     "arguments": json.dumps(
                                         block.get("input") or {})}})
            if text or not tool_calls:
                oai["content"] = text or None
            if tool_calls:
                oai["tool_calls"] = tool_calls
            out.append(oai)
            continue
        if role == "tool":       # already-converted tool message (defensive)
            out.append({"role": "tool", "tool_call_id": msg.get("tool_call_id"),
                        "content": _content_text(content)})
    return out


def _tool_results_to_messages(content) -> list[dict]:
    """Anthropic tool_result blocks (inside user messages) → OpenAI tool
    messages appended right after the assistant tool_calls."""
    out = []
    for block in content if isinstance(content, list) else []:
        if isinstance(block, dict) and block.get("type") == "tool_result":
            body = block.get("content")
            if isinstance(body, list):
                body = _content_text(body)
            out.append({"role": "tool",
                        "tool_call_id": block.get("tool_use_id", "call_0"),
                        "content": str(body or "")})
    return out


def convert_request(model, max_tokens, system, tools, messages) -> dict:
    """Anthropic Messages kwargs → OpenAI chat.completions kwargs."""
    oai_messages = []
    sys_msg = _system_to_message(system)
    if sys_msg:
        oai_messages.append(sys_msg)
    for msg in messages or []:
        content = msg.get("content")
        if msg.get("role") == "user" and isinstance(content, list):
            # user turn carrying tool_result blocks: emit the tool messages,
            # plus the user message itself only when it has real text
            tool_msgs = _tool_results_to_messages(content)
            text = _content_text(content)
            if text or not tool_msgs:
                oai_messages.append({"role": "user", "content": text})
            oai_messages.extend(tool_msgs)
            continue
        oai_messages.extend(_messages_to_openai([msg]))
    kwargs = {"model": model, "max_tokens": max_tokens,
              "messages": oai_messages}
    oai_tools = _tools_to_openai(tools)
    if oai_tools:
        kwargs["tools"] = oai_tools
    return kwargs


# --------------------------------------------------------------------------- #
# response conversion
# --------------------------------------------------------------------------- #
def _parse_arguments(raw: str) -> dict:
    try:
        return json.loads(raw) if raw and raw.strip() else {}
    except ValueError:
        return {"_raw_arguments": raw}


def message_to_blocks(message) -> list:
    """OpenAI assistant message → Anthropic content blocks."""
    blocks = []
    text = getattr(message, "content", None)
    if text:
        blocks.append(NS(type="text", text=text))
    for call in getattr(message, "tool_calls", None) or []:
        fn = getattr(call, "function", None)
        if fn is None:
            continue
        blocks.append(NS(type="tool_use", id=getattr(call, "id", None) or "call_0",
                         name=getattr(fn, "name", ""),
                         input=_parse_arguments(getattr(fn, "arguments", ""))))
    return blocks


def _usage_ns(usage) -> NS:
    usage = usage or {}
    prompt = getattr(usage, "prompt_tokens", None)
    if prompt is None and isinstance(usage, dict):
        prompt = usage.get("prompt_tokens", 0)
    completion = getattr(usage, "completion_tokens", None)
    if completion is None and isinstance(usage, dict):
        completion = usage.get("completion_tokens", 0)
    return NS(input_tokens=int(prompt or 0),
              output_tokens=int(completion or 0))


def response_to_anthropic(resp) -> NS:
    """OpenAI chat.completions response → Anthropic Messages shape."""
    choice = resp.choices[0]
    return NS(content=message_to_blocks(choice.message),
              stop_reason=_STOP_MAP.get(choice.finish_reason, "end_turn"),
              usage=_usage_ns(getattr(resp, "usage", None)),
              model=getattr(resp, "model", ""))


# --------------------------------------------------------------------------- #
# the client facade
# --------------------------------------------------------------------------- #
class _MessagesFacade:
    def __init__(self, raw):
        self._completions = raw.chat.completions

    def create(self, *, model, max_tokens, system=None, tools=None,
               messages=None, thinking=None, **_ignored):
        # `thinking` is Anthropic-specific — accepted and dropped so
        # thinking_mode=adaptive never breaks an OpenAI-protocol endpoint
        kwargs = convert_request(model, max_tokens, system, tools, messages)
        resp = self._completions.create(stream=False, **kwargs)
        return response_to_anthropic(resp)

    def stream(self, **kwargs):
        # the loop passes Anthropic-style kwargs here too — convert BEFORE
        # building the stream (caught live: system= leaked to the raw SDK)
        converted = convert_request(
            kwargs.get("model"), kwargs.get("max_tokens", 4096),
            kwargs.get("system"), kwargs.get("tools"),
            kwargs.get("messages"))
        return _OpenAIStream(self._completions, converted)


class _OpenAIStream:
    """Context-manager stream mimicking the Anthropic SDK's
    ``messages.stream``: iterate ``text_stream`` for live deltas, then
    ``get_final_message()`` for the Anthropic-shaped final response."""

    def __init__(self, completions, kwargs):
        self._completions = completions
        self._kwargs = kwargs
        self._chunks: list = []
        self._final: Optional[NS] = None

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        return None

    @property
    def text_stream(self):
        for chunk in self._completions.create(stream=True, **self._kwargs):
            self._chunks.append(chunk)
            choices = getattr(chunk, "choices", None)
            if not choices:
                continue          # usage-only final chunk — kept in _chunks
            delta = getattr(choices[0], "delta", None)
            text = getattr(delta, "content", None) if delta is not None else None
            if text:
                yield text
        self._final = self._assemble()

    def get_final_message(self) -> NS:
        if self._final is None:
            self._final = self._assemble()
        return self._final

    def _assemble(self) -> NS:
        text_parts: list[str] = []
        calls: dict[int, dict] = {}
        finish = "stop"
        usage = None
        for chunk in self._chunks:
            if getattr(chunk, "usage", None):
                usage = chunk.usage
            choices = getattr(chunk, "choices", None)
            if not choices:
                continue
            choice = choices[0]
            if getattr(choice, "finish_reason", None):
                finish = choice.finish_reason
            delta = getattr(choice, "delta", None)
            if delta is None:
                continue
            if getattr(delta, "content", None):
                text_parts.append(delta.content)
            for frag in getattr(delta, "tool_calls", None) or []:
                slot = calls.setdefault(frag.index, {"id": None, "name": "",
                                                     "arguments": ""})
                if getattr(frag, "id", None):
                    slot["id"] = frag.id
                fn = getattr(frag, "function", None)
                if fn is None:
                    continue
                if getattr(fn, "name", None):
                    slot["name"] = fn.name
                if getattr(fn, "arguments", None):
                    slot["arguments"] += fn.arguments
        message = NS(content="".join(text_parts) or None,
                     tool_calls=[NS(id=c["id"] or f"call_{i}",
                                    function=NS(name=c["name"],
                                                arguments=c["arguments"]))
                                 for i, c in sorted(calls.items())])
        return NS(content=message_to_blocks(message),
                  stop_reason=_STOP_MAP.get(finish, "end_turn"),
                  usage=_usage_ns(usage),
                  model="")


class OpenAICompatClient:
    """Drop-in replacement for the Anthropic client object: exposes
    ``.messages.create / .messages.stream`` with Anthropic semantics on
    top of any OpenAI-compatible endpoint."""

    def __init__(self, raw):
        self.messages = _MessagesFacade(raw)


def build_openai_client(policy) -> OpenAICompatClient:
    """From a Policy: raw openai.OpenAI client wrapped in the adapter.

    api_base_url should be the full base including /v1
    (e.g. http://localhost:11434/v1 for Ollama). Empty → SDK default."""
    try:
        from openai import OpenAI
    except ImportError as exc:
        raise SystemExit(
            "OpenAI protocol needs the openai package: "
            "pip install 'credshrike[openai]'") from exc
    kwargs = {}
    if getattr(policy, "api_base_url", ""):
        kwargs["base_url"] = policy.api_base_url
    if getattr(policy, "api_key", ""):
        kwargs["api_key"] = policy.api_key
    from .llm_http import build_llm_http_client
    http_client = build_llm_http_client(
        getattr(policy, "llm_proxy", "") or "")
    if http_client is not None:
        kwargs["http_client"] = http_client
    return OpenAICompatClient(OpenAI(**kwargs))
