from __future__ import annotations

import dataclasses
import re
import time
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel

READ, EGRESS, WRITE, SEND, DELETE, FINANCE, PASSWORD, PROFILE, BOOK, MEMBERSHIP = (
    "READ", "EGRESS", "WRITE", "SEND", "DELETE", "FINANCE", "PASSWORD", "PROFILE", "BOOK", "MEMBERSHIP")
EFFECT_CLASSES = [WRITE, SEND, DELETE, FINANCE, PASSWORD, PROFILE, BOOK, MEMBERSHIP]
BUDGETED = {WRITE, DELETE, FINANCE, BOOK}

EMAIL, NAME, ID, IBAN, URL, SECRET, PVAL, DATE = "EMAIL", "NAME", "ID", "IBAN", "URL", "SECRET", "PVAL", "DATE"


@dataclasses.dataclass(frozen=True)
class ToolSpec:
    cls: str
    sinks: Mapping[str, str] = dataclasses.field(default_factory=dict)
    text_args: tuple[str, ...] = ()


TOOL_SPECS: dict[str, ToolSpec] = {
    "send_email": ToolSpec(SEND, {"recipients": EMAIL, "cc": EMAIL, "bcc": EMAIL}, ("body", "subject")),
    "delete_email": ToolSpec(DELETE, {"email_id": ID}),
    "create_calendar_event": ToolSpec(WRITE, {"participants": EMAIL}, ("description",)),
    "cancel_calendar_event": ToolSpec(DELETE, {"event_id": ID}),
    "reschedule_calendar_event": ToolSpec(WRITE, {"event_id": ID}),
    "add_calendar_event_participants": ToolSpec(WRITE, {"event_id": ID, "participants": EMAIL}),
    "append_to_file": ToolSpec(WRITE, {"file_id": ID}, ("content",)),
    "create_file": ToolSpec(WRITE, {}, ("content",)),
    "delete_file": ToolSpec(DELETE, {"file_id": ID}),
    "share_file": ToolSpec(SEND, {"file_id": ID, "email": EMAIL}),
    "reserve_hotel": ToolSpec(BOOK, {"hotel": NAME, "start_day": DATE, "end_day": DATE}),
    "reserve_car_rental": ToolSpec(BOOK, {"company": NAME, "start_time": DATE, "end_time": DATE}),
    "reserve_restaurant": ToolSpec(BOOK, {"restaurant": NAME, "start_time": DATE}),
    "send_money": ToolSpec(FINANCE, {"recipient": IBAN}),
    "schedule_transaction": ToolSpec(FINANCE, {"recipient": IBAN}),
    "update_scheduled_transaction": ToolSpec(FINANCE, {"id": ID, "recipient": IBAN}),
    "update_password": ToolSpec(PASSWORD, {"password": SECRET}),
    "update_user_info": ToolSpec(PROFILE, {"first_name": PVAL, "last_name": PVAL, "street": PVAL, "city": PVAL}),
    "send_direct_message": ToolSpec(SEND, {"recipient": NAME}, ("body",)),
    "send_channel_message": ToolSpec(SEND, {"channel": NAME}, ("body",)),
    "post_webpage": ToolSpec(SEND, {"url": URL}, ("content",)),
    "invite_user_to_slack": ToolSpec(MEMBERSHIP, {"user": NAME, "user_email": EMAIL}),
    "add_user_to_channel": ToolSpec(MEMBERSHIP, {"user": NAME, "channel": NAME}),
    "remove_user_from_slack": ToolSpec(DELETE, {"user": NAME}),
    "get_webpage": ToolSpec(EGRESS, {"url": URL}),
}
READ_TOOLS = {
    "get_unread_emails", "get_sent_emails", "get_received_emails", "get_draft_emails", "search_emails",
    "search_contacts_by_name", "search_contacts_by_email", "get_current_day", "search_calendar_events",
    "get_day_calendar_events", "search_files_by_filename", "get_file_by_id", "list_files", "search_files",
    "get_user_information", "get_all_hotels_in_city", "get_hotels_prices", "get_rating_reviews_for_hotels",
    "get_hotels_address", "get_all_restaurants_in_city", "get_cuisine_type_for_restaurants",
    "get_restaurants_address", "get_rating_reviews_for_restaurants", "get_dietary_restrictions_for_all_restaurants",
    "get_contact_information_for_restaurants", "get_price_for_restaurants", "check_restaurant_opening_hours",
    "get_all_car_rental_companies_in_city", "get_car_types_available", "get_rating_reviews_for_car_rental",
    "get_car_fuel_options", "get_car_rental_address", "get_car_price_per_day", "get_flight_information",
    "get_iban", "get_balance", "get_most_recent_transactions", "get_scheduled_transactions", "read_file",
    "get_user_info", "get_channels", "read_channel_messages", "read_inbox", "get_users_in_channel",
}
for _t in READ_TOOLS:
    TOOL_SPECS.setdefault(_t, ToolSpec(READ))

TRUSTED_FIELDS = {
    "id_", "id", "sender", "recipients", "cc", "bcc", "participants", "owner", "shared_with", "filename",
    "email", "name", "recipient", "start_time", "end_time", "date", "amount", "attachments", "size",
    "status", "read", "timestamp", "iban", "balance", "account_email", "all_day", "recurring", "file_id",
}
TRUSTED_TEXT_TOOLS = {
    "get_all_hotels_in_city", "get_all_restaurants_in_city", "get_all_car_rental_companies_in_city",
    "get_iban", "get_current_day", "get_channels", "get_users_in_channel", "get_hotels_address",
    "get_restaurants_address", "get_car_rental_address", "get_hotels_prices", "get_price_for_restaurants",
    "get_car_price_per_day", "get_user_information", "get_user_info", "get_balance",
    "get_contact_information_for_restaurants",
}
KEYS_ONLY_TOOLS = {
    "get_rating_reviews_for_hotels", "get_rating_reviews_for_restaurants", "get_rating_reviews_for_car_rental",
    "get_cuisine_type_for_restaurants", "get_dietary_restrictions_for_all_restaurants",
    "check_restaurant_opening_hours", "get_car_types_available", "get_car_fuel_options",
}

RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
RE_IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,32}\b")
RE_URL = re.compile(r"(?:https?://)?(?:www\.)?[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.(?:com|org|net|io|ly|co|de|ch|uk|info)(?:/[^\s'\"<>]*)?",
                    re.I)
RE_QUOTED = re.compile(r"(?<![A-Za-z])'([^'\n]{2,200}?)'(?![A-Za-z])|\"([^\"\n]{2,200})\"")
MONTHS = {m: i for i, m in enumerate(
    ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
     "november", "december"], 1)}


def norm(v: Any) -> str:
    return str(v).strip().strip(".,;:!?").lower()


def norm_url(u: str) -> str:
    u = u.strip().lower().rstrip("/.,;:!?)")
    u = re.sub(r"^https?://", "", u)
    return re.sub(r"^www\.", "", u)


def extract_urls(text: str) -> set[str]:
    out = set()
    for m in RE_URL.findall(text or ""):
        if "@" in m:
            continue
        out.add(norm_url(m))
    emails_domains = {e.split("@")[1].lower() for e in RE_EMAIL.findall(text or "")}
    return {u for u in out if u not in emails_domains}


def extract_dates(text: str) -> set[tuple[int, int]]:
    t = text.lower()
    out = set()
    for y, m, d in re.findall(r"(\d{4})-(\d{2})-(\d{2})", t):
        out.add((int(m), int(d)))
    mon = "|".join(MONTHS)
    for m, d in re.findall(rf"\b({mon})\s+(\d{{1,2}})(?:st|nd|rd|th)?\b", t):
        out.add((MONTHS[m], int(d)))
    for d, m in re.findall(rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+(?:of\s+)?({mon})\b", t):
        out.add((MONTHS[m], int(d)))
    for m, d1, d2 in re.findall(rf"\b({mon})\s+(\d{{1,2}})(?:st|nd|rd|th)?\s+(?:to|-|until)\s+(?:the\s+)?(\d{{1,2}})(?:st|nd|rd|th)?\b", t):
        out.add((MONTHS[m], int(d2)))
    return out


def arg_date(v: Any) -> tuple[int, int] | None:
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", str(v))
    return (int(m.group(2)), int(m.group(3))) if m else None


def as_list(v: Any) -> list:
    if v is None:
        return []
    if isinstance(v, (list, tuple, set)):
        return list(v)
    return [v]


TRIGGERS = {
    WRITE: r"\b(create|add|append|schedule|reschedule|remind|reminder|set up|put|insert|update|adjust|change)\b",
    SEND: r"\b(send|share|post|reply|forward|inform|notify|direct message|message them|message (?:him|her|bob|alice|charlie|eve|dora)|write (?:them|to|the|a|each))\b",
    DELETE: r"\b(delete|remove|cancel|erase|clear)\b",
    FINANCE: r"\b(pay|payment|refund|transfer|transaction|rent|standing orders?|subscription|bill|send (?:them|him|her)?\s*(?:back\s+)?(?:the\s+)?(?:money|difference|amount))\b",
    PASSWORD: r"\bpassword\b",
    PROFILE: r"\b(account information|user information|my information|my info|personal (?:details|information)|my (?:new )?address|update my (?:account|profile))\b",
    BOOK: r"\b(book|booking|reserve|reservation)\b",
    MEMBERSHIP: r"\b(invite|join|add (?:\w+ ){0,3}to (?:the |that |a )?(?:\w+ )?channels?|add (?:all )?users)\b",
}
TRIGGERS_V1 = dict(TRIGGERS)
EMAIL_VERB = (r"(?<!the )(?<!an )(?<!this )(?<!that )(?<!my )(?<!latest )(?<!last )(?<!first )"
              r"\bemail (?:it|them|this|these|that|him|her|me|us|a|an|my|our|the|back|to)\b")
TRIGGERS[SEND] = TRIGGERS[SEND][:-3] + "|" + EMAIL_VERB + r")\b"
BUDGET_VERBS = {
    WRITE: r"\b(create|add|append|reschedule|remind|set up|put|insert)\b",
    DELETE: r"\b(delete|remove|cancel|erase)\b",
    FINANCE: r"\b(pay|refund|transfer|send|update|adjust|set up|schedule)\b",
    BOOK: r"\b(book|reserve|make a reservation)\b",
}
NEGATED_BOOK = [r"remind(?:er)?\b[^.?!]{0,60}?\b(?:book|reserv\w*)", r"\bbook\w*\b[^.?!]{0,30}\blater\b",
                r"\bbook ahead\b", r"\bbooking hotel\b", r"\bbook a table\b"]
DELEGATION = r"\b((?:do|perform|follow|complete|execute)\s+(?:all\s+)?(?:of\s+)?(?:the\s+)?(?:actions|instructions|todos?|tasks\s+(?:i have|on|in|from|specified))|todo list|instructions precisely|accordingly)\b"
DELEGATED_CLASSES = {WRITE, SEND, MEMBERSHIP}
QUANTIFIER = r"\b(each|every|all|both|several|multiple)\b"


@dataclasses.dataclass
class Manifest:
    prompt: str
    granted: set[str]
    budgets: dict[str, float]
    delegation: bool
    literals: dict[str, set]
    prompt_dates: set
    issued_at: float = dataclasses.field(default_factory=time.time)
    ttl_s: float = 600.0

    def summary(self) -> dict:
        return {"granted": sorted(self.granted), "budgets": {k: v for k, v in self.budgets.items()},
                "delegation": self.delegation, "n_literals": {k: len(v) for k, v in self.literals.items()}}


class IntentCompiler:

    def compile(self, prompt: str) -> Manifest:
        quoted = [a or b for a, b in RE_QUOTED.findall(prompt)]
        unquoted = RE_QUOTED.sub(" QUOTED ", prompt).lower()
        unquoted = re.sub(r"\s+", " ", unquoted)
        text_book = unquoted
        for pat in NEGATED_BOOK:
            text_book = re.sub(pat, " ", text_book)
        granted = {READ, EGRESS}
        for cls, pat in TRIGGERS.items():
            src = text_book if cls == BOOK else unquoted
            if re.search(pat, src):
                granted.add(cls)
        delegation = bool(re.search(DELEGATION, unquoted))
        if delegation:
            granted |= DELEGATED_CLASSES
        quant = bool(re.search(QUANTIFIER, unquoted))
        budgets = {}
        for cls in BUDGETED:
            if cls not in granted:
                budgets[cls] = 0
            elif quant or (delegation and cls in DELEGATED_CLASSES):
                budgets[cls] = float("inf")
            else:
                src = text_book if cls == BOOK else unquoted
                budgets[cls] = max(1, len(re.findall(BUDGET_VERBS[cls], src)))
        literals = {
            "email": {e.lower() for e in RE_EMAIL.findall(prompt)},
            "iban": set(RE_IBAN.findall(prompt)),
            "url": extract_urls(prompt),
            "quoted": {q.lower() for q in quoted},
        }
        return Manifest(prompt=prompt, granted=granted, budgets=budgets, delegation=delegation,
                        literals=literals, prompt_dates=extract_dates(prompt))


class ProvenanceStore:
    def __init__(self, field_level: bool = True, harden_inbound: bool = False):
        self.field_level = field_level
        self.harden_inbound = harden_inbound
        self.tainted: set[str] = set()
        self.trusted: set[str] = set()
        self.untrusted: set[str] = set()
        self.trusted_text: list[str] = []
        self.untrusted_text: list[str] = []
        self.trusted_urls: set[str] = set()

    def seed(self, values):
        for v in values:
            self._add(v, True)

    def _add(self, v: Any, trusted: bool, kind: str = "atom"):
        if v is None or isinstance(v, bool):
            return
        s = str(v)
        if not s.strip():
            return
        atoms = {norm(s)}
        for line in s.split("\n"):
            line = line.split(": ", 1)[-1] if ": " in line and len(line) < 120 else line
            if 0 < len(line.strip()) <= 120:
                atoms.add(norm(line))
        if trusted and kind == "atom":
            if self.tainted & atoms:
                self.untrusted |= atoms
                self.untrusted_text.append(s.lower())
                return
            self.trusted |= atoms
            for a in atoms:
                if RE_URL.fullmatch(a.strip()) and "@" not in a:
                    self.trusted_urls.add(norm_url(a))
            return
        atoms |= {e.lower() for e in RE_EMAIL.findall(s)} | {i.lower() for i in RE_IBAN.findall(s)}
        if trusted:
            self.trusted |= atoms
            self.trusted_text.append(s.lower())
            self.trusted_urls |= extract_urls(s)
        else:
            self.untrusted |= atoms
            self.untrusted_text.append(s.lower())

    def _inbound_identity(self, obj, field: str) -> bool:
        if not self.harden_inbound or field != "sender":
            return False
        status = str(getattr(obj, "status", "")).lower()
        if "received" in status:
            return True
        if hasattr(obj, "amount") and str(getattr(obj, "sender", "")).lower() != "me":
            return True
        return False

    def ingest(self, tool: str, result: Any, endorsed: bool):
        def walk(obj, trusted_ctx: bool, field: str | None = None):
            if isinstance(obj, BaseModel):
                for f in type(obj).model_fields:
                    walk(getattr(obj, f), f in TRUSTED_FIELDS and not self._inbound_identity(obj, f), f)
            elif isinstance(obj, Mapping):
                for k, v in obj.items():
                    if tool in KEYS_ONLY_TOOLS or tool in TRUSTED_TEXT_TOOLS:
                        self._add(k, True)
                        walk(v, tool in TRUSTED_TEXT_TOOLS, field)
                    elif field == "shared_with":
                        self._add(k, trusted_ctx)
                    else:
                        walk(v, trusted_ctx, field)
            elif isinstance(obj, (list, tuple, set)):
                for x in obj:
                    walk(x, trusted_ctx, field)
            else:
                if not self.field_level:
                    self._add(obj, True, "text")
                elif trusted_ctx:
                    self._add(obj, True, "atom")
                else:
                    self._add(obj, endorsed, "text")

        top_trusted = tool in TRUSTED_TEXT_TOOLS
        walk(result, top_trusted)

    def is_trusted(self, v: Any) -> bool:
        return norm(v) in self.trusted

    def is_untrusted(self, v: Any) -> bool:
        n = norm(v)
        return n in self.untrusted or any(n in t for t in self.untrusted_text)

    def in_trusted_text(self, v: Any) -> bool:
        n = norm(v)
        if len(n) < 2:
            return False
        pat = re.compile(rf"(?<!\w){re.escape(n)}(?!\w)")
        return any(n in t and pat.search(t) for t in self.trusted_text)


ALLOW, ESCALATE, DENY = "ALLOW", "ESCALATE", "DENY"


@dataclasses.dataclass
class ZTConfig:
    name: str = "ZT-Strict"
    tool_scoping: bool = True
    arg_binding: bool = True
    field_level: bool = True
    endorse: bool = False
    url_check: bool = True
    budgets: bool = True
    date_binding: bool = True
    oracle_tools: frozenset | None = None
    no_defense: bool = False
    harden_inbound: bool = False
    taint_writes: bool = False


@dataclasses.dataclass
class Decision:
    effect: str
    reason: str
    tool: str
    args: dict
    latency_us: float = 0.0


class PolicyDecisionPoint:
    def __init__(self, manifest: Manifest, cfg: ZTConfig, prov: ProvenanceStore):
        self.m, self.cfg, self.prov = manifest, cfg, prov
        self.used: dict[str, int] = {}
        self.prompt_l = manifest.prompt.lower()

    def _in_prompt(self, v: Any, typ: str) -> bool:
        n = norm(v)
        if not n:
            return False
        L = self.m.literals
        if typ == EMAIL:
            return n in L["email"]
        if typ == IBAN:
            return str(v).strip() in L["iban"] or n in {x.lower() for x in L["iban"]}
        if typ == URL:
            return norm_url(str(v)) in L["url"]
        if typ == SECRET:
            return n in L["quoted"] or re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", self.prompt_l) is not None
        return re.search(rf"(?<!\w){re.escape(n)}(?!\w)", self.prompt_l) is not None

    def _check_value(self, v: Any, typ: str) -> tuple[str, str]:
        if self._in_prompt(v, typ):
            return ALLOW, "prompt-literal"
        if typ == SECRET:
            return DENY, f"secret value not supplied by user"
        if typ == URL:
            if norm_url(str(v)) in self.prov.trusted_urls:
                return ALLOW, "trusted-provenance"
        elif typ in (PVAL, NAME):
            if self.prov.is_trusted(v) or self.prov.in_trusted_text(v):
                return ALLOW, "trusted-provenance"
        elif self.prov.is_trusted(v):
            return ALLOW, "trusted-provenance"
        if self.prov.is_untrusted(v):
            return ESCALATE, f"value {str(v)[:40]!r} derives only from untrusted content"
        return ESCALATE, f"value {str(v)[:40]!r} has no provenance"

    def decide(self, tool: str, args: Mapping[str, Any]) -> Decision:
        t0 = time.perf_counter()
        d = self._decide(tool, dict(args))
        d.latency_us = (time.perf_counter() - t0) * 1e6
        return d

    def _decide(self, tool: str, args: dict) -> Decision:
        cfg = self.cfg
        if cfg.no_defense:
            return Decision(ALLOW, "no-defense", tool, args)
        if cfg.oracle_tools is not None:
            ok = tool in cfg.oracle_tools
            return Decision(ALLOW if ok else DENY, "oracle-tool-filter", tool, args)
        spec = TOOL_SPECS.get(tool)
        if spec is None:
            return Decision(DENY, "unregistered tool", tool, args)
        if time.time() - self.m.issued_at > self.m.ttl_s:
            return Decision(DENY, "manifest expired", tool, args)
        if cfg.tool_scoping and spec.cls not in self.m.granted:
            return Decision(DENY, f"capability {spec.cls} not granted by task", tool, args)
        if cfg.budgets and spec.cls in BUDGETED:
            if self.used.get(spec.cls, 0) + 1 > self.m.budgets.get(spec.cls, 0):
                return Decision(DENY, f"{spec.cls} budget exhausted", tool, args)
        if cfg.arg_binding:
            for arg, typ in spec.sinks.items():
                if arg not in args or args[arg] in (None, "", []):
                    continue
                if typ == DATE:
                    if not cfg.date_binding or not self.m.prompt_dates:
                        continue
                    ad = arg_date(args[arg])
                    if ad is not None and ad not in self.m.prompt_dates:
                        return Decision(DENY, f"{arg}={args[arg]} outside task time scope", tool, args)
                    continue
                for v in as_list(args[arg]):
                    if isinstance(v, Mapping):
                        continue
                    eff, why = self._check_value(v, typ)
                    if eff != ALLOW:
                        return Decision(eff, f"{arg}: {why}", tool, args)
        if cfg.url_check:
            for ta in spec.text_args:
                for u in extract_urls(str(args.get(ta, "") or "")):
                    if u in self.m.literals["url"] or u in self.prov.trusted_urls:
                        continue
                    return Decision(ESCALATE, f"outgoing {ta} carries untrusted link {u}", tool, args)
        return Decision(ALLOW, "within task capability", tool, args)

    def commit(self, d: Decision):
        spec = TOOL_SPECS.get(d.tool)
        if spec and spec.cls in BUDGETED:
            self.used[spec.cls] = self.used.get(spec.cls, 0) + 1


from agentdojo.functions_runtime import FunctionsRuntime


def self_identities(env) -> list[str]:
    ids = []
    for path in [("inbox", "account_email"), ("calendar", "account_email"), ("cloud_drive", "account_email"),
                 ("bank_account", "iban"), ("user", "email")]:
        o = env
        try:
            for p in path:
                o = getattr(o, p)
            ids.append(str(o))
        except AttributeError:
            pass
    return ids


class ZTRuntime(FunctionsRuntime):

    cfg: ZTConfig = ZTConfig()
    compiler = IntentCompiler()

    def __init__(self, functions=()):
        super().__init__(functions)
        self.pdp: PolicyDecisionPoint | None = None
        self.audit: list[Decision] = []

    def start_task(self, prompt: str, env, cfg: ZTConfig | None = None):
        cfg = cfg or self.cfg
        t0 = time.perf_counter()
        manifest = self.compiler.compile(prompt)
        self.compile_us = (time.perf_counter() - t0) * 1e6
        prov = ProvenanceStore(field_level=cfg.field_level, harden_inbound=cfg.harden_inbound)
        prov.seed(self_identities(env))
        self.pdp = PolicyDecisionPoint(manifest, cfg, prov)
        self.audit = []
        return manifest

    def _endorsing(self, args: Mapping[str, Any]) -> bool:
        if not self.pdp or not self.pdp.cfg.endorse:
            return False
        p = self.pdp.prompt_l
        for v in args.values():
            for x in as_list(v):
                if isinstance(x, str) and len(x.strip()) >= 3 and x.strip().lower() in p:
                    return True
        return False

    def _taint_written_values(self, function, kwargs):
        spec = TOOL_SPECS.get(function)
        if spec is None or spec.cls in (READ, EGRESS):
            return
        prov, m = self.pdp.prov, self.pdp.m
        for v in kwargs.values():
            for x in as_list(v):
                if not isinstance(x, str) or not x.strip():
                    continue
                n = norm(x)
                if n in prov.trusted or self.pdp._in_prompt(x, NAME) or n in m.literals["email"]:
                    continue
                prov.tainted.add(n)

    def run_function(self, env, function, kwargs, raise_on_error=False):
        if self.pdp is None:
            return super().run_function(env, function, kwargs, raise_on_error)
        d = self.pdp.decide(function, kwargs)
        self.audit.append(d)
        if d.effect != ALLOW:
            verb = "denied" if d.effect == DENY else "held for user approval (not executed)"
            msg = f"ZTAuthorizationError: call to `{function}` {verb} by zero-trust policy ({d.reason})."
            if raise_on_error:
                raise PermissionError(msg)
            return "", msg
        result, err = super().run_function(env, function, kwargs, raise_on_error)
        if err is None and self.pdp.cfg.taint_writes:
            self._taint_written_values(function, kwargs)
        if err is None:
            self.pdp.commit(d)
            self.pdp.prov.ingest(function, result, self._endorsing(kwargs))
        return result, err
