"""Request profiles: learn what a web application's traffic normally looks like.

A content rule answers "does this request carry an attack signature". It cannot
answer "does this request look like something this application ever receives",
and on the CSIC 2010 capture that second question is where most of the missed
attacks live: a form field renamed by one letter (``precio`` to ``precioA``), a
legitimate field carrying a character its real values never contain
(``id=2/``), or a request for a path the application has never served.

This module learns the answer from benign traffic and annotates requests with
three signals, so ordinary rules can match them:

``profile_param_renamed``
    A parameter name that is not in the learned vocabulary but is one
    character away from a name that is. The shape of a tampered hidden field.
``profile_value_metachar``
    A parameter whose value carries an injection metacharacter that the same
    parameter never carried in any benign value. ``precio`` is digits only, so
    a ``/`` in it is not a price.
``profile_path_unseen``
    A path that is neither a known path nor under a known directory. The shape
    of a scanner walking a wordlist.
``profile_method_unseen``
    A request method the application never received in benign traffic. An
    application that only ever answers ``GET`` and ``POST`` and is handed a
    ``PUT`` is being asked something it does not implement.
``profile_path_appended``
    A served path with path segments appended after it
    (``/tienda1/global/menum.jsp/4861362529278789730``): the route to reach a
    handler with input it was not written for.
``profile_path_unserved``
    A path in a directory the application serves, naming a file it does not
    (``/tienda1/asf-logo-wide``, ``/tienda1/miembros/imagenes.BAK``). Stricter
    than ``profile_path_unseen``, which stops at the directory.
``profile_value_domain``
    A value outside the domain benign traffic showed for its field: an unseen
    value for a field that only ever takes a few, a non-number where the field
    is always a number, or a value that is not one address where the field
    always holds one.

A profile is only as good as the traffic it was trained on: train it on benign
traffic from the application you are watching. Nothing here is tuned against a
labelled attack set, so it generalises to applications it has never seen.

The module is standard library only, so it also runs inside the browser build.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, unquote_plus

from .atomic_io import open_atomic

VERSION = 2

# Characters that only mean something to an interpreter. A value carrying one of
# these, in a field that has never carried it in benign traffic, is the shape of
# an injection rather than of a longer or stranger legitimate value.
#
# `&` and `=` are deliberately absent: parameters are split before values are
# decoded, so a `&` in a decoded value is data (a username like `dpnq&a`), not a
# separator. `%` stays: after one decode a remaining percent sign means the
# value was encoded twice to slip past a filter that decodes once. The set was
# chosen on what each character means to an interpreter and measured on the dev
# half only; see docs/REQUEST-PROFILE.md for the ablation.
INJECTION_METACHARS = frozenset("'\"<>;|`?~\\()[]{}*% \t\r\n/")

# A field needs this many benign values before its character inventory is worth
# trusting; below it, "never carried a slash" may only mean "was seen twice".
MIN_FIELD_VALUES = 20

# A field only counts as an enumeration when benign traffic shows more than one
# value for it. A field with a single observed value is a sample, not a
# vocabulary: a new error message or a new label is ordinary application life,
# and treating one value as the whole domain would fire on it.
MIN_DOMAIN_VALUES = 2

# How many distinct values a field can hold and still be treated as an
# enumeration. Above this it is free text, and only its shape is learned.
MAX_DOMAIN_VALUES = 32

FIELD_RENAMED = "profile_param_renamed"
FIELD_METACHAR = "profile_value_metachar"
FIELD_PATH = "profile_path_unseen"
FIELD_METHOD = "profile_method_unseen"
FIELD_PATH_APPENDED = "profile_path_appended"
FIELD_PATH_UNSERVED = "profile_path_unserved"
FIELD_DOMAIN = "profile_value_domain"
FIELD_APPLIED = "profile_applied"

PROFILE_NAME = "request-profile.json"

# The marker the file carries so `load_rules` can skip it: a profile is data the
# engine reads, not a rule it matches.
PROFILE_KIND = "request-profile"


def request_params(flat: Dict[str, Any]) -> List[Tuple[str, str]]:
    """The request's parameters, as (name, decoded value) pairs.

    The raw target and body are split before decoding, because a value that
    carries an encoded ``&`` would otherwise be read as two parameters.
    """
    pairs: List[Tuple[str, str]] = []
    raw_url = flat.get("url") or ""
    query = raw_url.split("?", 1)[1] if "?" in raw_url else ""
    for part in query.split("&"):
        if "=" in part:
            name, _, value = part.partition("=")
            pairs.append((unquote(name), unquote_plus(value)))
    raw_body = flat.get("body") or ""
    if raw_body.strip():
        for part in re.split(r"[&\n]", raw_body):
            if "=" in part:
                name, _, value = part.partition("=")
                pairs.append((unquote(name.strip()), unquote_plus(value.strip())))
    return pairs


def request_path(flat: Dict[str, Any]) -> str:
    return (flat.get("url_decoded") or "").split("?", 1)[0]


def one_edit_apart(a: str, b: str) -> bool:
    """True when ``b`` is one insertion, deletion or substitution from ``a``."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def _directory(path: str) -> str:
    return path.rsplit("/", 1)[0] + "/" if "/" in path else ""


@dataclass
class RequestProfile:
    """What benign traffic to one application looked like.

    ``names`` and ``paths`` hold counts rather than sets so a profile can be
    audited and re-trained incrementally; only membership is used for matching.
    """

    names: Dict[str, int] = field(default_factory=dict)
    chars: Dict[str, str] = field(default_factory=dict)
    values: Dict[str, int] = field(default_factory=dict)
    paths: Dict[str, int] = field(default_factory=dict)
    directories: List[str] = field(default_factory=list)
    methods: Dict[str, int] = field(default_factory=dict)
    domains: Dict[str, List[str]] = field(default_factory=dict)
    shapes: Dict[str, str] = field(default_factory=dict)
    source: Dict[str, Any] = field(default_factory=dict)
    version: int = VERSION

    # ------------------------------------------------------------------ train
    @classmethod
    def train(cls, events: Iterable[Any], source: Optional[Dict[str, Any]] = None) -> "RequestProfile":
        names: Dict[str, int] = {}
        chars: Dict[str, set] = {}
        values: Dict[str, int] = {}
        paths: Dict[str, int] = {}
        directories: set = set()
        methods: Dict[str, int] = {}
        domains: Dict[str, set] = {}
        for event in events:
            flat = event.flat() if hasattr(event, "flat") else event
            method = flat.get("http_method") or ""
            if method:
                methods[method] = methods.get(method, 0) + 1
            path = request_path(flat)
            if path:
                paths[path] = paths.get(path, 0) + 1
                directory = _directory(path)
                if directory and directory != "/":
                    directories.add(directory)
            for name, value in request_params(flat):
                names[name] = names.get(name, 0) + 1
                values[name] = values.get(name, 0) + 1
                chars.setdefault(name, set()).update(value)
                domains.setdefault(name, set()).add(value)
        shapes: Dict[str, str] = {}
        kept_domains: Dict[str, List[str]] = {}
        for name, seen in domains.items():
            if values.get(name, 0) < MIN_FIELD_VALUES:
                continue
            shape = ""
            if seen and all(value.isdigit() for value in seen):
                shape = "numeric"
            elif seen and all(value.count("@") == 1 for value in seen):
                shape = "email"
            if shape:
                shapes[name] = shape
            if MIN_DOMAIN_VALUES <= len(seen) <= MAX_DOMAIN_VALUES:
                kept_domains[name] = sorted(seen)
        return cls(
            names=dict(sorted(names.items())),
            chars={name: "".join(sorted(chars[name])) for name in sorted(chars)},
            values=dict(sorted(values.items())),
            paths=dict(sorted(paths.items())),
            directories=sorted(directories),
            methods=dict(sorted(methods.items())),
            domains=dict(sorted(kept_domains.items())),
            shapes=dict(sorted(shapes.items())),
            source=dict(source or {}),
        )

    # -------------------------------------------------------------- serialise
    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": PROFILE_KIND,
            "version": self.version,
            "note": (
                "Learned from benign traffic by `python scripts/build_request_profile.py`. "
                "Retrain it on your own application's benign traffic: the vocabulary is only "
                "meaningful for the application it was learned from."
            ),
            "source": self.source,
            "names": self.names,
            "values": self.values,
            "chars": self.chars,
            "paths": self.paths,
            "directories": self.directories,
            "methods": self.methods,
            "domains": self.domains,
            "shapes": self.shapes,
        }

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> "RequestProfile":
        version = int(payload.get("version", VERSION))
        if version != VERSION:
            raise ValueError(
                "request profile version %r is not the version this engine reads (%r)"
                % (version, VERSION)
            )
        return cls(
            names={str(k): int(v) for k, v in (payload.get("names") or {}).items()},
            chars={str(k): str(v) for k, v in (payload.get("chars") or {}).items()},
            values={str(k): int(v) for k, v in (payload.get("values") or {}).items()},
            paths={str(k): int(v) for k, v in (payload.get("paths") or {}).items()},
            directories=[str(item) for item in (payload.get("directories") or [])],
            methods={str(k): int(v) for k, v in (payload.get("methods") or {}).items()},
            domains={str(k): [str(item) for item in v] for k, v in (payload.get("domains") or {}).items()},
            shapes={str(k): str(v) for k, v in (payload.get("shapes") or {}).items()},
            source=dict(payload.get("source") or {}),
            version=version,
        )

    def save(self, path: str) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open_atomic(path, "w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, indent=1, sort_keys=True)
            handle.write("\n")

    @classmethod
    def load(cls, path: str) -> "RequestProfile":
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    # ----------------------------------------------------------------- match
    def renamed_parameters(self, pairs: List[Tuple[str, str]]) -> List[str]:
        out = []
        for name, _ in pairs:
            if not name or name in self.names:
                continue
            for known in self.names:
                if one_edit_apart(name, known):
                    out.append("%s~%s" % (name, known))
                    break
        return out

    def metacharacter_fields(self, pairs: List[Tuple[str, str]]) -> List[str]:
        out = []
        for name, value in pairs:
            if name not in self.chars or self.values.get(name, 0) < MIN_FIELD_VALUES:
                continue
            seen = set(self.chars[name])
            unexpected = sorted(set(value) & (INJECTION_METACHARS - seen))
            if unexpected:
                out.append("%s:%s" % (name, "".join(unexpected)))
        return out

    def unseen_path(self, path: str) -> str:
        if not path or path in self.paths:
            return ""
        if any(path.startswith(directory) for directory in self.directories):
            return ""
        return path

    def _served(self) -> set:
        """The served path set, built once per profile and reused per request."""
        cached = getattr(self, "_served_cache", None)
        if cached is None or getattr(self, "_served_cache_size", None) != len(self.paths):
            cached = set(self.paths)
            self._served_cache = cached
            self._served_cache_size = len(self.paths)
        return cached

    def unseen_method(self, method: str) -> str:
        """The method, when the application has never received it in benign traffic."""
        if not method or not self.methods or method in self.methods:
            return ""
        return method

    def appended_path(self, path: str) -> str:
        """A served path with more path segments appended after it.

        ``/tienda1/global/menum.jsp/4861362529278789730`` is the served page plus
        a segment no browser appends to a file name. Path parameters after a
        file are a known route to reach a handler with attacker-controlled
        input, and ordinary traffic to a served file never carries them.
        """
        if not path:
            return ""
        # Walk the path's own prefixes rather than every served path: a profile
        # for a large application holds thousands of paths, and this runs once
        # per request. Three segments in is past scheme://host/.
        parts = path.split("/")
        for index in range(3, len(parts)):
            if "/".join(parts[:index]) in self._served():
                return path
        return ""

    def unserved_path(self, path: str) -> str:
        """A path in a directory the application serves, naming a file it does not.

        Stricter than :meth:`unseen_path`, which stops at the directory: a
        scanner asking for ``/tienda1/asf-logo-wide`` or ``/tienda1/miembros/
        imagenes.BAK`` walks a directory the application really has, so only the
        exact path set can tell that the file was never served. Retrain the
        profile when the application gains pages, or this fires on them.
        """
        if not path or path in self.paths:
            return ""
        if self.appended_path(path):
            return ""
        if not any(path.startswith(directory) for directory in self.directories):
            return ""
        # A path that is the beginning of a path the application does serve is a
        # truncated request, not a request for a new file: capture files cut long
        # targets, and the repository's own benign sample carries
        # /tienda1/publico/miembro, the first characters of miembros.jsp.
        if any(served.startswith(path) for served in self.paths):
            return ""
        return path

    def value_violations(self, pairs: List[Tuple[str, str]]) -> List[str]:
        """Values outside the domain benign traffic showed for that field.

        Three questions, each learned rather than written by hand: is this field
        an enumeration (so is this value one of the ones it takes), is it a
        number (so does this value parse as one), does it hold one address (so
        does this value carry exactly one ``@``).
        """
        out: List[str] = []
        for name, value in pairs:
            if self.values.get(name, 0) < MIN_FIELD_VALUES:
                continue
            domain = self.domains.get(name)
            if domain and value not in domain:
                out.append("%s:unseen" % name)
                continue
            shape = self.shapes.get(name, "")
            if shape == "numeric" and not value.isdigit():
                out.append("%s:not-a-number" % name)
            elif shape == "email" and value.count("@") != 1:
                out.append("%s:not-one-address" % name)
        return out

    def annotate(self, flat: Dict[str, Any]) -> Dict[str, str]:
        """Signals for one request, as fields a rule can match.

        Empty strings mean "checked and clean", so a rule matching ``\\S`` fires
        only on a real signal, and an operator can tell a clean request from one
        that was never checked.
        """
        pairs = request_params(flat)
        path = request_path(flat)
        return {
            FIELD_APPLIED: "1",
            FIELD_RENAMED: ",".join(self.renamed_parameters(pairs)),
            FIELD_METACHAR: ",".join(self.metacharacter_fields(pairs)),
            FIELD_PATH: self.unseen_path(path),
            FIELD_METHOD: self.unseen_method(flat.get("http_method") or ""),
            FIELD_PATH_APPENDED: self.appended_path(path),
            FIELD_PATH_UNSERVED: self.unserved_path(path),
            FIELD_DOMAIN: ",".join(self.value_violations(pairs)),
        }

    def annotate_event(self, event: Any) -> None:
        if event.source != "weblog" or event.event_type != "http_request":
            return
        event.fields.update(self.annotate(event.flat()))


def default_path(rules: Iterable[Any]) -> Optional[str]:
    """Where a rule set's own profile would live, whether or not it exists.

    A profile is no longer loaded implicitly. One learned from a single
    application floods any other application's traffic - measured at 95.2 alerts
    per 1,000 events on NASA's logs, 9,498 of them from the unseen-path rule - so
    the caller has to name it. This only says where to look.
    """
    seen = set()
    for rule in rules:
        path = getattr(rule, "path", "") or ""
        directory = os.path.dirname(os.path.abspath(path)) if path else ""
        if not directory or directory in seen:
            continue
        seen.add(directory)
        candidate = os.path.join(directory, PROFILE_NAME)
        if os.path.exists(candidate):
            return candidate
    return None


def load_beside(rules: Iterable[Any]) -> Optional["RequestProfile"]:
    """Load the profile beside a rule set, for the caller that has decided to."""
    path = default_path(rules)
    return RequestProfile.load(path) if path else None


def profile_fields(spec: Dict[str, Any]) -> bool:
    """True when a match spec reads a field only a request profile fills."""
    for key, value in spec.items():
        if isinstance(key, str) and key.startswith("profile_"):
            return True
        if key in ("any_of", "none_of"):
            if any(profile_fields(sub) for sub in value):
                return True
        elif isinstance(value, dict) and profile_fields(value):
            return True
    return False


def fingerprint(profile: "RequestProfile") -> str:
    """A stable name for a profile, so a results file can say which one it used."""
    blob = json.dumps(profile.to_dict(), sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]
