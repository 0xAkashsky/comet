"""Offline profile of the AI mapper's packet plan for a repository: no model calls, no writes to the repository.

Shows what the survey and outline triage phases would send (packet counts and sizes). Later phases depend on the
model's answers, so they are not estimated here.
Usage: python tools/profile_mapping.py <repository> [core|all|core_frontend]
"""
import json
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from comet.source import Sources
from comet import mapping as m


def main():
    repo = Path(sys.argv[1]).resolve();scope = sys.argv[2] if len(sys.argv) > 2 else "core"
    with tempfile.TemporaryDirectory() as tmp:
        started = time.perf_counter()
        source = Sources(repo, Path(tmp) / "snapshot");source.inventory()
        inventory_seconds = time.perf_counter() - started
        files = source.mapped_files(scope)
        started = time.perf_counter()
        source.warm(files)  # in a scan this runs in the background while the survey model call is in flight
        outline_seconds = time.perf_counter() - started
        started = time.perf_counter()
        survey = m.survey_task(source, files)
        batches = m.outline_batches(source, files, [], {})
        plan_seconds = time.perf_counter() - started
        survey_chars = sum(m._span_chars(source, s) for s in survey["source_ranges"]) + len(json.dumps(survey["layout"]))
        sizes = [sum(source.outline_cost(f, m.FULL_TEXT_CHARS)[1] for f in b["files"]) for b in batches]
        depth = Counter(source.outline_cost(f, m.FULL_TEXT_CHARS)[0] for f in files)
        source_chars = sum(len(source.text(f)) for f in files)
        print(json.dumps({"repository_files": len(source.index), "mapped_files": len(files), "scope": scope,
            "roles": dict(Counter(v.get("role") for v in source.index.values())), "excluded_files": len(source.excluded),
            "mapped_source_chars": source_chars, "inventory_seconds": round(inventory_seconds, 1),
            "outline_build_seconds_parallel": round(outline_seconds, 1), "plan_seconds": round(plan_seconds, 1),
            "survey": {"key_files": len(survey["source_ranges"]), "packet_chars": survey_chars},
            "outline_triage": {"packets": len(batches), "packet_chars_total": sum(sizes), "packet_chars_max": max(sizes, default=0),
                "files_whole": depth.get("full", 0), "files_as_outline": depth.get("outline", 0),
                "truncated_outlines": sum(source.outline(f)["truncated"] for f in files),
                "compression": round(sum(sizes) / source_chars, 3) if source_chars else None},
            "notice": "Survey and triage only. Tracing, sweep and audit packets depend on the model's verdicts."}, indent=2))


if __name__ == "__main__":
    main()
