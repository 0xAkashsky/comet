"""Inventory reporting only. No scan decisions, source bodies or paths in session metadata."""
from collections import Counter
import os
import re


VERSION = 1
_CLASS_SUFFIX = re.compile(r"Tests?\.(cs|java|kt|scala|swift)$", re.I)
TEST_DIRS = frozenset(("tests", "test", "__tests__", "__test__", "spec", "specs", "e2e",
                           "cypress", "playwright", "testdata", "__mocks__", "test-utils", "testutils"))


def display_role(path, role):
    """A word ending in 'test' does not by itself identify a test class."""
    if role != "test":
        return role
    folders, _, name = path.rpartition("/")
    match = _CLASS_SUFFIX.search(name)
    if (match and match.start() and name[match.start()] == "t"
            and name[match.start()-1].isalnum()
            and not TEST_DIRS.intersection(folders.lower().split("/"))):
        return "ambiguous_suffix"
    return role


class InventoryAudit:
    """One writer (the inventory coordinator). Group unopened paths to avoid leaking names."""
    def __init__(self):
        self.encountered = 0
        self.omitted = Counter()
        self.directories = Counter()
        self.formats = Counter()
        self.confidence = Counter()
        self.labels = Counter()
        self.rules = {}
        self.exceptions = {}
        self.elapsed_ms = None

    def unsupported(self, name):
        self.omitted["unsupported"] += 1
        suffix = os.path.splitext(name)[1].lower()
        if not suffix:
            suffix = "(no extension)"
        elif not re.fullmatch(r"\.[a-z0-9]{1,12}", suffix) or (
                len(self.formats) >= 64 and suffix not in self.formats):
            suffix = "(other)"
        self.formats[suffix] += 1

    def classified(self, path, role, reason, exception=None):
        # Store a shared rule once. inventory.json and excluded[] already carry each reason.
        rule = self.rules.get(reason)
        if rule is None:
            confidence = "medium"
            if reason in ("dependency lockfile", "documentation", "security-relevant documentation",
                          "large data file", "vendored third-party library directory"):
                confidence = "high"
            elif reason in ("unclassified script (kept)", "generated code", "minified/bundled build output",
                            "browser-only package (UI framework, no server dependencies)"):
                confidence = "low"
            rule = self.rules[reason] = {"label": role, "confidence": confidence}
        label = exception or display_role(path, role)
        if label != role:
            self.exceptions[path] = {"label": label, "confidence": "low"}
            self.confidence["low"] += 1
        else:
            self.confidence[rule["confidence"]] += 1
        self.labels[label] += 1

    def summary(self, indexed, excluded, candidates):
        omitted = sum(self.omitted.values())
        return {"version": VERSION, "encountered_files": self.encountered,
                "indexed": indexed, "classified_excluded": excluded, "omitted": dict(self.omitted),
                "unaccounted": self.encountered - indexed - excluded - omitted,
                "skipped_directories": dict(self.directories),
                "mapping_candidates": candidates, "readable_outside_initial_scope": indexed - candidates,
                "labels": dict(self.labels), "confidence": dict(self.confidence),
                "exceptions": len(self.exceptions), "inventory_ms": self.elapsed_ms}
