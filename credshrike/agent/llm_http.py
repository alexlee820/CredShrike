"""HTTP client for LLM SDKs, honouring the LLM-only proxy.

Two independent proxy settings:
    socks_proxy — SMB/LDAP/ADWS/Kerberos traffic (credshrike/socks_proxy.py)
    llm_proxy   — ONLY the Anthropic/OpenAI SDK HTTP traffic (this module)

They compose freely: one, both, or neither. SOCKS proxies for httpx need
the socksio package (pip install "httpx[socks]") — checked eagerly so a
misconfigured run fails before any SMB traffic, not mid-sweep.
"""
from __future__ import annotations

from typing import Optional


def build_llm_http_client(proxy_url: Optional[str]):
    """httpx.Client for the anthropic/openai SDK ``http_client=`` param.

    None/empty → None (SDK builds its own default client). Long timeout so
    large streaming sweeps are never cut by a client default (the SDK's own
    default is 600s — matched here)."""
    if not proxy_url:
        return None
    import httpx
    if proxy_url.lower().startswith("socks") :
        import importlib.util
        if importlib.util.find_spec("socksio") is None:
            raise SystemExit(
                f"llm_proxy {proxy_url!r} is a SOCKS proxy but httpx needs "
                "the socksio package: pip install 'httpx[socks]'")
    return httpx.Client(proxy=proxy_url,
                        timeout=httpx.Timeout(600.0, connect=30.0))
