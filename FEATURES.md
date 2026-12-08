# CredShrike — Feature & Options Guide

Everything CredShrike can do, and every switch that changes how it does it.
For deep details see [`docs/REFERENCE.md`](docs/REFERENCE.md); this file is
the map.

> **Core principle**: read-only by construction. No write/delete/execute
> handler exists in the tool registry, and the transport interface has no
> such method to implement. The worst any prompt injection can do is read.

---

## 1. What it does

Sweeps SMB shares across a Windows domain with an LLM analyst reading
every file, extracting credentials / PII / financial / internal-network
findings into a merged HTML report — while masking sensitive values before
they ever reach the model, caching everything it learns, and being able
to resume after a crash.

## 2. Presets (`credshrike agent --preset …`)

| Preset | Scope | Notes |
|---|---|---|
| `domain` *(default, bare invocation)* | every computer in the domain | per-host context windows, cross-host credential merge, index report |
| `host` | only the explicit `--host(s)` | full-content review of every file |
| `regex-sweep` | one share at a time | Snaffler-triage + regex, AI judges hits (fast/cheap) |
| *(custom)* | — | `--goal "…"` is the task itself |

Old names `full-domain` / `full` / `snaffler` still work as aliases.
For `domain`/`host`, `--goal` becomes an operator **focus** (extra
instructions injected into every share-analysis prompt); scope stays fixed.

## 3. Analysis pipeline

| Option | Default | What it does |
|---|---|---|
| `--analysis-mode` | `stream` | `stream`: walkers feed one LLM thread per share (micro-batches, code-side ledger enforces coverage). `batch`: dump-then-analyze with auto-split |
| `--analysis-triage` / `--no-analysis-triage` | on | Snaffler 4-layer read/no-read rules (implies stream): ① DISCARD junk → Known FPs tab ② ARTIFACT (.kdbx/dumps/keys…) → Report-only files tab, tiered black/red/yellow ③ RELAY (~19 config/script/cert groups) → streamed to the LLM ④ GREEN fallback. Detection stays 100% LLM |
| `--max-concurrent-llm` | 4 | global in-flight LLM requests |
| `--max-shares-in-flight` | 4 | shares analyzed concurrently (stream) |
| `--concurrency` | 10 | parallel SMB reads (impacket transport) |
| `--context-limit` | 0 (off) | your model's window → auto-compaction of old tool results at 75% |

## 4. LLM endpoints

| Option | Default | Notes |
|---|---|---|
| `--api-protocol` | `anthropic` | `openai` speaks `/v1/chat/completions` (Ollama, vLLM, LM Studio, OpenRouter, OpenAI…) via an adapter — tools/streaming/usage converted both ways |
| `--api-base-url` | — | endpoint override; **include `/v1`** for openai protocol |
| `--api-key` / `--model` | env / `claude-opus-5` | |
| `--stream` / `--no-stream` | on | SSE live output; auto-fallback if rejected |
| `--prompt-cache` / `--no-prompt-cache` | on | `cache_control` prefill reuse (anthropic protocol); automatic server-side for openai |
| `--thinking` | adaptive | anthropic-only; dropped on the wire for openai protocol |

## 5. Enumeration transports

| Option | Default | Notes |
|---|---|---|
| `--transport` | `impacket` | direct SMB sockets |
| | `cs-mcp` | through a Cobalt Strike beacon via the official [cobaltstrike-mcp-server](https://github.com/Cobalt-Strike/cobaltstrike-mcp-server) (CS 4.13+). Only `ls`/`net view`/`net share`/`download` templates; batched level-walking beats beacon sleep; `--host localhost` enumerates the beacon's own machine |
| `--cs-mcp-url` / `--cs-mcp-token` | — | official server endpoint + bearer token |
| `--cs-beacon` | first | beacon id, `first`, or `affinity` (hostname match → that beacon, else round-robin) |
| `--cs-sleep-boost '5 50:60 50'` | off | `sleep 5 50` at run start, `sleep 60 50` at end, every beacon |
| `--socks-proxy` | — | SOCKS/HTTP proxy for SMB/LDAP/ADWS **only** — LLM calls stay direct (unlike proxychains) |
| `--llm-proxy` | — | proxy for the **AI calls only** (http:// native; socks5:// needs `httpx[socks]`) — independent of `--socks-proxy`, use both to split traffic |

## 6. Privacy masking (PasteGuard)

| Option | Default | Notes |
|---|---|---|
| `--mask-pii` | off (on in web UI) | emails, usernames, IPs, phones, cards (Luhn), IBAN, VAT |
| `--mask-secrets` | off (on in web UI) | API keys, JWTs, private keys, `*PASSWORD` assignments, DSNs |
| `--mask-semantic` | off | GLiNER names/addresses (`pip install "credshrike[semantic]"` — pulls torch) |
| `--no-surrogates` / `--surrogate-style` | on / `name` | same-length pseudonyms (`Alice Smith`→`Amber Scott`); styles `name`/`syllable`/`masked` |
| `--mask-email-domain` / `--mask-netbios-domain` | `corp.local` / `corp` | surrogate domain normalization |
| `--no-mask-restore` | off | leave placeholders in the report (max privacy) |

One shared surrogate factory per host: the same account is the same name
in every share/batch (bare, `DOMAIN\user`, email, profile path all align);
restored findings get the 🔒 PasteGuard badge.

## 7. Resume + inventory cache

| Option | Notes |
|---|---|
| `--resume <run_dir>` / `--resume latest` | continue an interrupted domain sweep: done hosts skipped, done shares reused, stream-mode file verdicts carried over (no LLM replay), budget restored; fingerprint mismatch refuses and names the changed keys |
| `credshrike runs list` | every run with progress + resumable flag + the copy-paste resume command |
| `--no-cache` / `--refresh` / `--cache-ttl-hours` / `--no-content-cache` | the shared `runs/.cache/inventory.db`: computers/shares/listings/reads survive runs (size+mtime freshness); re-sweeps only fetch what changed — **cached reads are exempt from the read budget**. Git-ignored |

## 8. Safety rails

| Option | Notes |
|---|---|
| `--read-gate` `none/ai/size` | flag oversize files instead of reading them |
| `--redact` / `--redact-pattern` | literal/regex masking before the LLM |
| `--scan-patterns` | custom regexes for regex-sweep |
| `--skip-exts` | extensions to skip entirely |
| budgets | **OFF by default for `domain`/`host` sweeps** (the operator scoped the read; banner shows `OFF (deterministic sweep)`). Agent-driven presets keep 100 calls / 10 MiB / 30 min; any `--max-tool-calls`/`--read-budget-mb`/`--wall-clock-minutes` overrides; the skip line names which one blew |
| audit | every tool call → redacted JSONL |

## 9. Commands

```
credshrike agent   … presets, everything above
credshrike smb     list-shares / ls / read / stat / permissions   (no LLM)
credshrike domain  computers [--source ldap|adws] [--filter …]    (no LLM)
credshrike runs    list                                            (no LLM)
credshrike mask    [--pii --secrets --semantic --restore] file|-   (no LLM, no SMB)
credshrike ui      [--port 8080]  → http://127.0.0.1:8080
```

## 10. Web UI (`credshrike ui`)

Main form = connection + credentials + endpoint + scope (preset, protocol,
focus, hosts, DC, SOCKS, debug, resume dropdown). Collapsed sections hold
the defaults: **analysis & LLM**, **privacy masking**, **read gate &
redaction**, **limits & budgets**. During a run the page is a live monitor
(All / Walking / SMB / AI-thread tabs, per-share chips). Port auto-bumps
+1 when occupied.

## 11. Reports

Tabbed self-contained HTML per host (Overview / Credentials / Findings /
Sweep hits / Computers / Shares / SMB activity / AI report / Transcript /
Audit) plus, with triage on, **Report-only files** and **Known FPs** tabs;
domain sweeps add a merged index (coverage matrix, cross-host
credentials, host filter). Each host is labelled `collected via …`
(direct SMB / Cobalt Strike beacon N).
