"""Tests for the OpenAI-compatible protocol adapter
(credshrike/agent/openai_compat.py) — fake raw client, no network, no
openai package needed."""
import json
from types import SimpleNamespace as NS

import pytest

from credshrike.agent.openai_compat import (OpenAICompatClient,
                                            convert_request,
                                            response_to_anthropic)


# --------------------------------------------------------------------------- #
# fakes
# --------------------------------------------------------------------------- #
class FakeCompletions:
    def __init__(self, response=None, chunks=None):
        self.response = response
        self.chunks = chunks
        self.calls = []

    def create(self, *, stream=False, **kwargs):
        # guard: Anthropic-style kwargs must NEVER reach the wire — a live
        # server rejects unknown keys (system= leaked here once, unseen by
        # this fake until it started asserting)
        assert "system" not in kwargs, "Anthropic kwargs leaked to the wire"
        for tool in kwargs.get("tools") or []:
            fn = tool.get("function", {})
            assert "input_schema" not in fn, "input_schema leaked to the wire"
        self.calls.append(dict(kwargs, stream=stream))
        if stream:
            return iter(self.chunks or [])
        return self.response


def _client(response=None, chunks=None):
    completions = FakeCompletions(response=response, chunks=chunks)
    raw = NS(chat=NS(completions=completions))
    return OpenAICompatClient(raw), completions


def _oai_response(text=None, tool_calls=None, finish="stop",
                  prompt=100, completion=42):
    message = NS(content=text,
                 tool_calls=[NS(id=tc["id"], function=NS(
                     name=tc["name"], arguments=tc["arguments"]))
                     for tc in (tool_calls or [])])
    return NS(choices=[NS(message=message, finish_reason=finish)],
               usage=NS(prompt_tokens=prompt, completion_tokens=completion),
               model="fake-model")


# --------------------------------------------------------------------------- #
# request conversion
# --------------------------------------------------------------------------- #

def test_request_conversion_system_tools_and_messages():
    kwargs = convert_request(
        model="qwen3", max_tokens=8000,
        system="You are CredShrike.",
        tools=[{"name": "smb_list_shares", "description": "list shares",
                "input_schema": {"type": "object"}}],
        messages=[
            {"role": "user", "content": "check shares"},
            {"role": "assistant", "content": [
                {"type": "text", "text": "listing..."},
                {"type": "tool_use", "id": "call_1", "name": "smb_list_shares",
                 "input": {"host": "fs01"}}]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "call_1",
                 "content": "IT, Data"}]},
        ])
    msgs = kwargs["messages"]
    assert msgs[0] == {"role": "system", "content": "You are CredShrike."}
    assert msgs[1] == {"role": "user", "content": "check shares"}
    assert msgs[2]["role"] == "assistant"
    assert msgs[2]["content"] == "listing..."
    assert msgs[2]["tool_calls"][0]["function"]["name"] == "smb_list_shares"
    assert json.loads(msgs[2]["tool_calls"][0]["function"]["arguments"]) == \
        {"host": "fs01"}
    assert msgs[3] == {"role": "tool", "tool_call_id": "call_1",
                       "content": "IT, Data"}
    assert kwargs["tools"][0]["function"]["parameters"] == {"type": "object"}
    assert kwargs["model"] == "qwen3" and kwargs["max_tokens"] == 8000


def test_request_system_blocks_and_cache_control_are_flattened():
    kwargs = convert_request(
        model="m", max_tokens=1,
        system=[{"type": "text", "text": "line1",
                 "cache_control": {"type": "ephemeral"}},
                {"type": "text", "text": "line2"}],
        tools=None, messages=[{"role": "user", "content": "hi"}])
    assert kwargs["messages"][0] == {"role": "system",
                                     "content": "line1\nline2"}
    assert "tools" not in kwargs


# --------------------------------------------------------------------------- #
# response conversion
# --------------------------------------------------------------------------- #

def test_response_text_and_tool_calls():
    resp = _oai_response(
        text="found it",
        tool_calls=[{"id": "call_9", "name": "smb_read_file",
                     "arguments": json.dumps({"share": "IT"})}],
        finish="tool_calls")
    out = response_to_anthropic(resp)
    assert out.stop_reason == "tool_use"
    assert out.usage.input_tokens == 100 and out.usage.output_tokens == 42
    kinds = [(b.type, getattr(b, "text", None)) for b in out.content]
    assert kinds == [("text", "found it"), ("tool_use", None)]
    tu = out.content[1]
    assert tu.name == "smb_read_file" and tu.input == {"share": "IT"}


def test_response_stop_reason_mapping_and_bad_json_arguments():
    resp = _oai_response(finish="length",
                         tool_calls=[{"id": "c", "name": "t",
                                      "arguments": "{not json"}])
    out = response_to_anthropic(resp)
    assert out.stop_reason == "max_tokens"
    assert out.content[0].input == {"_raw_arguments": "{not json"}


def test_create_facade_drops_thinking_and_maps_response():
    client, completions = _client(response=_oai_response(text="done"))
    resp = client.messages.create(
        model="m", max_tokens=10, system="s", tools=[], messages=[],
        thinking={"type": "adaptive"})
    sent = completions.calls[0]
    assert "thinking" not in sent and sent["stream"] is False
    assert resp.stop_reason == "end_turn"
    assert resp.content[0].text == "done"


# --------------------------------------------------------------------------- #
# streaming
# --------------------------------------------------------------------------- #

def _stream_chunks():
    return [
        NS(choices=[NS(delta=NS(content="Hello"), finish_reason=None)]),
        NS(choices=[NS(delta=NS(content=" world"), finish_reason=None)]),
        NS(choices=[NS(delta=NS(content=None, tool_calls=[NS(
            index=0, id="call_1", function=NS(name="smb_read_file",
                                              arguments='{"sha'))]),
            finish_reason=None)]),
        NS(choices=[NS(delta=NS(content=None, tool_calls=[NS(
            index=0, id=None, function=NS(name=None,
                                          arguments='re": "IT"}'))]),
            finish_reason=None)]),
        NS(choices=[NS(delta=NS(content=None), finish_reason="tool_calls")]),
        NS(choices=[], usage=NS(prompt_tokens=55, completion_tokens=7)),
    ]


def test_stream_yields_deltas_and_assembles_final_message():
    client, completions = _client(chunks=_stream_chunks())
    with client.messages.stream(model="m", max_tokens=10, system="s",
                                tools=None, messages=[]) as stream:
        deltas = list(stream.text_stream)
        final = stream.get_final_message()
    assert deltas == ["Hello", " world"]
    assert final.stop_reason == "tool_use"
    assert final.usage.input_tokens == 55
    text = [b for b in final.content if b.type == "text"]
    tools = [b for b in final.content if b.type == "tool_use"]
    assert text[0].text == "Hello world"
    assert tools[0].name == "smb_read_file"
    assert tools[0].input == {"share": "IT"}
    assert completions.calls[0]["stream"] is True


# --------------------------------------------------------------------------- #
# integration with the real AgentLoop path
# --------------------------------------------------------------------------- #

def test_agent_loop_runs_one_tool_turn_over_openai_protocol(tmp_path):
    """The full loop over the adapter: goal → tool_use → tool_result →
    final text, using the same NS shapes the loop already consumes."""
    from credshrike.agent.audit import AuditLog
    from credshrike.agent.loop import AgentLoop
    from credshrike.agent.session import AgentSession
    from credshrike.config import Policy
    from credshrike.credentials import Credential
    from test_agent import FakeSMB
    import credshrike.agent.session as session_mod
    import credshrike.smb_session as smb_mod

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(session_mod.AgentSession, "smb",
                        lambda self, host: FakeSMB())

    def _no_real(*a, **k):
        raise ConnectionError("no real SMB in tests")
    monkeypatch.setattr(smb_mod, "create_smb_session", _no_real)

    first = _oai_response(
        tool_calls=[{"id": "call_1", "name": "smb_list_shares",
                     "arguments": json.dumps({"host": "fs01"})}],
        finish="tool_calls")
    second = _oai_response(text="share review complete", finish="stop")
    responses = iter([first, second])

    def fake_create(*, stream=False, **kw):
        completions.calls.append(dict(kw, stream=stream))
        return iter([]) if stream else next(responses)

    client, completions = _client()
    completions.create = fake_create

    policy = Policy()
    policy.stream = False            # exercise the plain create path
    audit = AuditLog.new_run(str(tmp_path))
    session = AgentSession(
        Credential.from_args("password", "svc", "corp.local", password="pw"),
        policy, audit, hosts=["fs01"])
    loop = AgentLoop(client, session, policy, audit, echo=lambda l: None)
    try:
        result = loop.run("review the shares")
        assert result == "share review complete"
        # the tool actually ran through the executor (FakeSMB share IT)
        sent = [c for c in completions.calls]
        assert len(sent) == 2
        tool_msgs = [m for c in sent for m in c["messages"]
                     if m.get("role") == "tool"]
        assert tool_msgs and "IT" in tool_msgs[0]["content"]
    finally:
        monkeypatch.undo()
