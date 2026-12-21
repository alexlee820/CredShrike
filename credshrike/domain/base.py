"""Unified interface for domain computer queries.

Two implementations: LDAP (:mod:`.ldap_source`) and ADWS
(:mod:`.adws_source`). Both map rows onto :class:`ComputerRecord` so callers
(including the LLM tool layer) never care which transport answered.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional, Protocol


@dataclass
class ComputerRecord:
    cn: str = ""                       # common name (NetBIOS-style)
    dns_name: str = ""                 # dNSHostName
    sam_account: str = ""              # sAMAccountName (usually CN$)
    operating_system: str = ""         # operatingSystem [+ version]
    os_version: str = ""
    object_sid: str = ""
    description: str = ""
    distinguished_name: str = ""
    member_of: list[str] = field(default_factory=list)
    last_logon: Optional[str] = None
    when_changed: Optional[str] = None
    is_dc: bool = False                # userAccountControl & 0x2000
    disabled: bool = False             # userAccountControl & 0x2
    raw: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# userAccountControl flags we decode
UF_ACCOUNTDISABLE = 0x0002
UF_SERVER_TRUST_ACCOUNT = 0x2000
UF_WORKSTATION_TRUST_ACCOUNT = 0x1000


def computer_record_from_attributes(attrs: dict) -> ComputerRecord:
    """Build a ComputerRecord from a generic {ldap_attr_name: [values]} map,
    normalizing what both LDAP and ADWS return."""
    def first(name, default=""):
        vals = attrs.get(name) or []
        return vals[0] if vals else default

    uac = 0
    try:
        uac = int(first("userAccountControl", "0") or 0)
    except ValueError:
        pass
    os_name = first("operatingSystem")
    os_ver = first("operatingSystemVersion")
    return ComputerRecord(
        cn=first("cn"),
        dns_name=first("dNSHostName"),
        sam_account=first("sAMAccountName"),
        operating_system=os_name,
        os_version=os_ver,
        object_sid=first("objectSid"),
        description=first("description"),
        distinguished_name=first("distinguishedName"),
        member_of=list(attrs.get("memberOf") or []),
        last_logon=first("lastLogonTimestamp") or None,
        when_changed=first("whenChanged") or None,
        is_dc=bool(uac & UF_SERVER_TRUST_ACCOUNT),
        disabled=bool(uac & UF_ACCOUNTDISABLE),
        raw={k: v for k, v in attrs.items()
             if k not in ("objectSid", "userAccountControl", "memberOf")},
    )


COMPUTER_ATTRS = ["cn", "dNSHostName", "sAMAccountName", "operatingSystem",
                  "operatingSystemVersion", "objectSid", "description",
                  "distinguishedName", "memberOf", "lastLogonTimestamp",
                  "whenChanged", "userAccountControl"]

DEFAULT_COMPUTER_FILTER = "(objectClass=computer)"


class DirectorySource(Protocol):
    """Anything that can enumerate computer objects from the directory."""

    name: str

    def list_computers(self, filter_ext: str = "", attrs: Optional[list[str]] = None) -> list[ComputerRecord]:
        ...


# --------------------------------------------------------------------------- #
# host exclusion & Domain Controller identification (shared by orchestrator
# and ToolExecutor so both sweep and interactive modes enforce identical rules)
# --------------------------------------------------------------------------- #
def _norm_host_tokens(host: str) -> set[str]:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return set()
    # strip optional :port
    if ":" in h and not h.startswith("["):
        h = h.split(":", 1)[0]
    short = h.split(".", 1)[0]
    return {h, short}


def is_dc_computer(record=None, *, host: str = "", dc_hint: str = "",
                   known_dcs=()) -> bool:
    """True when a target host/ComputerRecord is a Domain Controller.

    Layered detection:
      1. AD userAccountControl SERVER_TRUST_ACCOUNT flag (record.is_dc)
      2. Distinguished name inside OU=Domain Controllers
      3. Matches configured --dc host (FQDN or short name)
      4. Matches any known DC entry discovered earlier in the session
    """
    candidates: set[str] = _norm_host_tokens(host)
    if record is not None:
        is_dc = getattr(record, "is_dc", None) if not isinstance(record, dict) else record.get("is_dc")
        if is_dc:
            return True
        dn = (getattr(record, "distinguished_name", "") if not isinstance(record, dict)
              else record.get("distinguished_name", "")) or ""
        if "ou=domain controllers," in dn.lower():
            return True
        for attr in ("dns_name", "cn"):
            val = getattr(record, attr, "") if not isinstance(record, dict) else record.get(attr, "")
            candidates |= _norm_host_tokens(val)
    if dc_hint and (candidates & _norm_host_tokens(dc_hint)):
        return True
    for known in known_dcs or ():
        if isinstance(known, (dict, ComputerRecord)):
            k_is_dc = known.get("is_dc") if isinstance(known, dict) else known.is_dc
            k_dn = (known.get("distinguished_name", "") if isinstance(known, dict)
                    else known.distinguished_name) or ""
            if not k_is_dc and "ou=domain controllers," not in k_dn.lower():
                continue
            k_tokens = set()
            for attr in ("dns_name", "cn"):
                val = known.get(attr, "") if isinstance(known, dict) else getattr(known, attr, "")
                k_tokens |= _norm_host_tokens(val)
            if candidates & k_tokens:
                return True
        elif candidates & _norm_host_tokens(str(known)):
            return True
    return False


def matches_exclude_pattern(host: str, patterns, *, record=None) -> bool:
    """Case-insensitive exact or glob wildcard match (fnmatch) against a host's
    FQDN, short name, and CN (e.g. 'sql*', 'DC01.corp.local', '10.0.0.5')."""
    if not patterns:
        return False
    import fnmatch
    tokens = _norm_host_tokens(host)
    if record is not None:
        for attr in ("dns_name", "cn"):
            val = getattr(record, attr, "") if not isinstance(record, dict) else record.get(attr, "")
            tokens |= _norm_host_tokens(val)
    for raw in patterns:
        pat = (raw or "").strip().lower()
        if not pat:
            continue
        if any(fnmatch.fnmatchcase(tok, pat) for tok in tokens):
            return True
    return False


def host_exclusion_reason(host: str, exclude_hosts=(), *, record=None,
                          skip_dc: bool = False, dc_hint: str = "",
                          known_dcs=()) -> Optional[str]:
    """Return 'skipped-dc', 'excluded', or None if the host is allowed for SMB."""
    if skip_dc and is_dc_computer(record, host=host, dc_hint=dc_hint, known_dcs=known_dcs):
        return "skipped-dc"
    if matches_exclude_pattern(host, exclude_hosts, record=record):
        return "excluded"
    return None
