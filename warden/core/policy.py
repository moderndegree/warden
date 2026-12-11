"""Policy: a named, versioned guard configuration, validated against `warden/policy/schema.json`.

    Policy.load("policies/examples/rules-only.yaml")      # YAML or JSON
    Policy.from_dict(config.load("guard.json"))           # today's guard.json is policy v0

A policy is immutable once loaded: `cfg` is a private copy in canonical form. Every verdict records the policy's
`name`, `version` and `hash` (sha256 of the canonical JSON, comment keys excluded), so a decision can be traced to
the exact rules that made it.

"""
import copy
import hashlib
import json
import logging
import os
import re
from pathlib import Path

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "policy" / "schema.json"
RENAMED = {"lev": "model", "on_lev_down": "on_model_down", "redact": "sensitive_information"}   # pre-0.1 keys
BOUNDARY_ALIASES = {"input": "prompt"}                           # API name -> policy boundary
log = logging.getLogger("warden")
_schema = None


class PolicyError(ValueError):
    pass


def schema():
    global _schema
    if _schema is None:
        _schema = json.loads(SCHEMA_PATH.read_text())
    return _schema


def _type_ok(v, t):
    types = t if isinstance(t, list) else [t]
    checks = {"object": lambda x: isinstance(x, dict), "array": lambda x: isinstance(x, list),
              "string": lambda x: isinstance(x, str), "boolean": lambda x: isinstance(x, bool),
              "integer": lambda x: isinstance(x, int) and not isinstance(x, bool),
              "number": lambda x: isinstance(x, (int, float)) and not isinstance(x, bool),
              "null": lambda x: x is None}
    return any(checks[t](v) for t in types)


def validate(value, sch, path="$"):
    """The subset of JSON Schema that schema.json uses. Returns [(path, message, kind)]; kind 'unknown' marks a key
    the schema doesn't know (a warning, so configs with retired keys still load)."""
    errs = []
    if "anyOf" in sch:
        results = [validate(value, s, path) for s in sch["anyOf"]]
        for r in results:                              # a form matches if it has nothing worse than unknown keys
            if all(kind == "unknown" for _, _, kind in r):
                return r
        return [(path, "matches none of the allowed forms", "type")]
    if "type" in sch and not _type_ok(value, sch["type"]):
        return [(path, f"expected {sch['type']}, got {type(value).__name__}", "type")]
    if "pattern" in sch and isinstance(value, str) and not re.search(sch["pattern"], value):
        errs.append((path, f"{value!r} doesn't match {sch['pattern']}", "pattern"))
    if "enum" in sch and value not in sch["enum"]:
        errs.append((path, f"{value!r} is not one of {sch['enum']}", "enum"))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in sch and value < sch["minimum"]:
            errs.append((path, f"{value} < minimum {sch['minimum']}", "range"))
        if "maximum" in sch and value > sch["maximum"]:
            errs.append((path, f"{value} > maximum {sch['maximum']}", "range"))
        if "exclusiveMinimum" in sch and value <= sch["exclusiveMinimum"]:
            errs.append((path, f"{value} <= {sch['exclusiveMinimum']}", "range"))
    if isinstance(value, dict):
        for k in sch.get("required", []):
            if k not in value:
                errs.append((path, f"missing required key {k!r}", "required"))
        props, pats = sch.get("properties", {}), sch.get("patternProperties", {})
        for k, v in value.items():
            if k in props:
                errs += validate(v, props[k], f"{path}.{k}")
            elif k.startswith("_"):                    # comments and internal markers (`_model`); not hashed either
                continue
            elif any(k.startswith(p.lstrip("^")) for p in pats):     # only '^prefix' patterns are used
                continue
            elif isinstance(sch.get("additionalProperties"), dict):
                errs += validate(v, sch["additionalProperties"], f"{path}.{k}")
            elif sch.get("additionalProperties") is False:
                errs.append((f"{path}.{k}", "unknown key", "unknown"))
    if isinstance(value, list) and "items" in sch:
        for i, v in enumerate(value):
            errs += validate(v, sch["items"], f"{path}[{i}]")
    return errs


def _renamed(cfg):
    """Errors for boundary keys from before 0.1 (a clear message instead of a silently ignored unknown key)."""
    return [f"boundaries.{name}.{old}: renamed to {new!r}" for name, b in (cfg.get("boundaries") or {}).items()
            if isinstance(b, dict) for old, new in RENAMED.items() if old in b]


def _semantic(cfg):
    errs = []
    qs = cfg.get("questions", {})
    for name, b in cfg.get("boundaries", {}).items():
        for key in ("questions", "definition_questions"):
            for q in b.get(key, []):
                if q not in qs:
                    errs.append(f"boundaries.{name}.{key}: unknown question {q!r}")
        if b.get("definition_questions") and name != "content":
            errs.append(f"boundaries.{name}.definition_questions: only the content boundary checks tool definitions")
        if b.get("model") and not b.get("questions"):
            errs.append(f"boundaries.{name}: model is on but no questions are listed")
    from ..detectors.sensitive import KNOWN_TYPES
    sections = [("sensitive_information", cfg.get("sensitive_information"))] + [
        (f"boundaries.{n}.sensitive_information", b.get("sensitive_information"))
        for n, b in cfg.get("boundaries", {}).items() if isinstance(b.get("sensitive_information"), dict)]
    custom = {r["name"].upper().replace(" ", "_") for _, s in sections if s for r in s.get("regexes", [])}
    ner = {t for _, s in sections if s and s.get("ner") for t in (s["ner"].get("entities") or {"PERSON": "NAME", "LOCATION": "ADDRESS"}).values()}
    for where, s in sections:
        for t in (s or {}).get("entities", {}):
            if t not in KNOWN_TYPES | custom | ner | {"SECRETS", "PII", "*"}:
                errs.append(f"{where}.entities: unknown entity type {t!r}")
    for key in ("add_tools", "tools"):
        for i, t in enumerate((cfg.get("tool_calls") or {}).get(key) or []):
            try:
                re.compile(t["match"])
            except (re.error, TypeError, KeyError) as e:
                errs.append(f"tool_calls.{key}[{i}].match: not a valid regex ({e})")
    no_model = (cfg.get("decision_model") or {}).get("backend", "systemone") == "rules_only"
    al = (cfg.get("tool_calls") or {}).get("alignment") or {}
    al_backend = (al.get("decision_model") or {}).get("backend", (cfg.get("decision_model") or {}).get("backend", "systemone"))
    if al.get("when", "off") != "off" and al_backend == "rules_only":
        errs.append("tool_calls.alignment: needs a decision_model (the backend is rules_only)")
    for name, b in cfg.get("boundaries", {}).items():
        esc = b.get("escalate")
        if esc and {**(cfg.get("decision_model") or {}), **esc["decision_model"]}.get("backend", "systemone") == "rules_only":
            errs.append(f"boundaries.{name}.escalate: needs a model (the backend is rules_only)")
        g = b.get("grounding")
        if g and no_model:
            cls = (g.get("classifier") if isinstance(g, dict) else None) or (cfg.get("grounding") or {}).get("classifier", "decision_model")
            if cls == "decision_model":
                errs.append(f"boundaries.{name}.grounding: needs a decision_model or a granite_guardian classifier")
        if b.get("denied_topics") and no_model:
            errs.append(f"boundaries.{name}.denied_topics: needs a decision_model (the backend is rules_only)")
        cf = b.get("content_filters")
        if cf and no_model:
            top = cfg.get("content_filters") or {}
            cls = (cf.get("classifier") if isinstance(cf, dict) else None) or top.get("classifier", "decision_model")
            if cls == "decision_model":
                errs.append(f"boundaries.{name}.content_filters: the classifier is the decision model, but the backend "
                            "is rules_only; configure decision_model or a safety_model classifier")
    th = cfg.get("thresholds", {})
    if th and th.get("medium", 0) > th.get("high", 1):
        errs.append("thresholds: medium is above high")
    return errs


def content_hash(cfg):
    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if not k.startswith("_")}
        if isinstance(o, list):
            return [strip(v) for v in o]
        return o
    blob = json.dumps(strip(cfg), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


def _merge(base, over):
    """Deep merge for `extends`: mappings merge key by key; lists and scalars from `over` replace."""
    if isinstance(base, dict) and isinstance(over, dict):
        out = dict(base)
        for k, v in over.items():
            out[k] = _merge(base[k], v) if k in base else v
        return out
    return over


def resolve_extends(cfg, source=None, depth=0):
    """`extends: default` (the packaged policy), a packaged profile's name (defaults/profiles/), or a path (relative to the extending file). Up to 5 levels."""
    if not isinstance(cfg, dict) or "extends" not in cfg:
        return cfg
    if depth >= 5:
        raise PolicyError("policy extends more than 5 levels deep")
    ref = cfg["extends"]
    if not isinstance(ref, str) or not ref:
        raise PolicyError("extends: expected 'default' or a policy file path")
    packaged = Path(__file__).resolve().parent.parent / "defaults"
    if ref == "default":
        p = packaged / "guard.json"
    elif re.fullmatch(r"[a-z][a-z0-9-]{0,40}", ref) and (packaged / "profiles" / f"{ref}.json").is_file():
        p = packaged / "profiles" / f"{ref}.json"       # a packaged profile, by name
    else:
        p = Path(ref).expanduser()
        if not p.is_absolute() and source:
            p = Path(source).expanduser().resolve().parent / p
    base = resolve_extends(_read(p), p, depth + 1)
    child = {k: v for k, v in cfg.items() if k != "extends"}
    return _merge(base, child)


def _read(p):
    p = Path(p)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as e:
        raise PolicyError(f"cannot read policy {p}: {e.strerror}") from None
    if p.suffix in (".yaml", ".yml"):
        import yaml
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise PolicyError(f"{p}: a policy is a mapping")
    return data


MODEL_SLOTS = (("content_filters", "classifier"), ("grounding", "classifier"), ("denied_topics", "prefilter"))
MODEL_ENV_FIELDS = ("url", "model", "format", "api_key_env")
DECISION_ENV_FIELDS = ("backend", "url", "model", "api_key_env")


def _env_name(*parts):
    return "_".join(re.sub(r"[^A-Z0-9]", "_", p.upper()) for p in parts)


def resolve_models(cfg):
    """Named models and environment overrides, applied before validation (so the policy hash covers the result).

    `models: {safety: {backend: safety_model, format: qwen3guard, url: …, model: …}}` defines a model once;
    `content_filters.classifier`, `grounding.classifier` and `denied_topics.prefilter` (top level or per boundary)
    name it. Swapping a model is then one edit, or no edit at all:
        WARDEN_MODEL_<NAME>_URL / _MODEL / _FORMAT / _API_KEY_ENV     override a named model's field
        WARDEN_DECISION_MODEL_BACKEND / _URL / _MODEL / _API_KEY_ENV  override the decision_model section
    """
    cfg = copy.deepcopy(cfg)
    dm = cfg.get("decision_model")
    if isinstance(dm, dict):
        for f in DECISION_ENV_FIELDS:
            v = os.environ.get(_env_name("WARDEN_DECISION_MODEL", f))
            if v:
                dm[f] = v
    models = cfg.get("models") or {}
    if not isinstance(models, dict):
        return cfg                                     # the schema reports it
    for name, m in models.items():
        if isinstance(m, dict):
            for f in MODEL_ENV_FIELDS:
                v = os.environ.get(_env_name("WARDEN_MODEL", name, f))
                if v:
                    m[f] = v

    def sub(obj, key, where):
        v = obj.get(key)
        if not isinstance(v, str) or v == "decision_model":
            return
        if v not in models or not isinstance(models[v], dict):
            have = ", ".join(sorted(models)) or "none defined"
            raise PolicyError(f"{where}.{key}: no model named {v!r} in `models` ({have})")
        m = {k: x for k, x in models[v].items() if k != "description"}
        if key == "prefilter":                          # an embeddings endpoint: no backend/format keys
            m = {k: x for k, x in m.items() if k not in ("backend", "format")}
            m = {**m, **{k: x for k, x in obj.items() if k == "min_similarity"}}
        obj[key] = {**m, "_model": v}

    for sec, key in MODEL_SLOTS:
        if isinstance(cfg.get(sec), dict):
            sub(cfg[sec], key, sec)
        for bname, b in (cfg.get("boundaries") or {}).items():
            if isinstance(b, dict) and isinstance(b.get(sec), dict):
                sub(b[sec], key, f"boundaries.{bname}.{sec}")
    return cfg


from ..backends import DecisionError  # noqa: E402


class Policy:
    __slots__ = ("_cfg", "name", "version", "hash", "source", "warnings", "_det")

    def __init__(self, cfg, name=None, source=None):
        cfg = resolve_models(resolve_extends(cfg, source))
        problems = validate(cfg, schema())
        errors = [f"{p}: {m}" for p, m, kind in problems if kind != "unknown"] + _renamed(cfg)
        cfg = copy.deepcopy(cfg)
        errors += _semantic(cfg)
        if errors:
            raise PolicyError("invalid policy" + (f" {source}" if source else "") + ":\n  " + "\n  ".join(errors))
        self._cfg, self._det = cfg, {}
        for name in cfg["boundaries"]:                # build policy detectors now: bad regexes fail at load
            for key in ("words", "sensitive_information", "content_filters", "denied_topics", "grounding", "bedrock"):
                try:
                    self.detector(name, key)
                except (ValueError, DecisionError) as e:      # incl. EndpointNotAllowed
                    raise PolicyError(f"invalid policy{' ' + str(source) if source else ''}: boundaries.{name}.{key}: {e}") from None
        self.warnings = [f"{p}: unknown key (ignored)" for p, m, kind in problems if kind == "unknown"]
        for w in self.warnings:
            log.debug("warden policy: %s", w)
        self._cfg = cfg
        self.name = cfg.get("name") or (Path(source).stem if source else "guard")
        self.version = str(cfg.get("version", "0"))
        self.hash = content_hash(cfg)
        self.source = str(source) if source else None

    @classmethod
    def from_dict(cls, cfg, name=None, source=None):
        return cls(cfg, name, source)

    @classmethod
    def load(cls, path):
        p = Path(path).expanduser()
        return cls(_read(p), source=p)

    @property
    def cfg(self):
        """The canonical config. Treat it as read-only: a policy doesn't change once loaded."""
        return self._cfg

    def boundary(self, name):
        name = BOUNDARY_ALIASES.get(name, name)
        try:
            return self._cfg["boundaries"][name]
        except KeyError:
            raise PolicyError(f"policy {self.name!r} has no boundary {name!r}") from None

    def section(self, boundary, key):
        """A boundary's view of a top-level section (`words`, `sensitive_information`, …): None when off.
        Boundary value true → the top-level object; an object → merged over it (dicts merged, lists appended)."""
        b = self.boundary(boundary)
        val = b.get(key)
        if not val:
            return None
        top = self._cfg.get(key) or {}
        if val is True:
            return top
        out = dict(top)
        for k, v in val.items():
            if isinstance(v, dict) and isinstance(out.get(k), dict):
                out[k] = {**out[k], **v}
            elif isinstance(v, list) and isinstance(out.get(k), list):
                out[k] = out[k] + v
            else:
                out[k] = v
        return out

    def detector(self, boundary, key):
        """The configured policy detector for a boundary (built once per policy)."""
        boundary = BOUNDARY_ALIASES.get(boundary, boundary)
        if (boundary, key) not in self._det:
            sec = self.section(boundary, key)
            det = None
            if sec is not None:
                if key == "words":
                    from ..detectors.words import WordFilter
                    det = WordFilter(sec)
                elif key == "sensitive_information":
                    from ..detectors.sensitive import SensitiveInfo
                    det = SensitiveInfo(sec)
                elif key == "content_filters":
                    from ..detectors.content import ContentFilters
                    det = ContentFilters(sec, self.network) if sec.get("filters") else None
                elif key == "bedrock":
                    from ..detectors.bedrock import BedrockGuardrail
                    det = BedrockGuardrail(sec, self.network)
                elif key == "grounding":
                    from ..detectors.grounding import Grounding
                    det = Grounding(sec, self.network)
                elif key == "denied_topics":
                    from ..detectors.topics import DeniedTopics
                    det = DeniedTopics(sec, self.network) if sec.get("topics") else None
            self._det[(boundary, key)] = det
        return self._det[(boundary, key)]

    @property
    def model_only_can_block(self):
        return (self._cfg.get("aggregation") or {}).get("model_only_can_block") or {}

    @property
    def network(self):
        return self._cfg.get("network") or {}

    @property
    def ref(self):
        return {"name": self.name, "version": self.version, "hash": self.hash}
