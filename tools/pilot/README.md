# Mapping pilot

A bounded, paid check of the AI mapper on the seeded example `examples/polyglot_fixture`. It uses
composer-2.5 only and stops after mapping.

1. Build the answer key. It lives here, outside the fixture, so a scan can never read it:

       python tools/pilot/build_answer_key.py

2. Run a map-only scan in WSL:

       env COMET_TEST_ONLY_COMPOSER=1 timeout 1800 python -m comet scan --repo examples/polyglot_fixture \
           --map-only --model composer-2.5 --expert composer-2.5

3. Score it. This is read-only and makes no model calls:

       python tools/pilot/evaluate_mapping.py examples/polyglot_fixture/.comet/scans/<assessment-id>

   The report covers entrypoint recall (traced, dismissed or missed), sink recall (reached or swept),
   triage recall, dead-sink handling, excluded files, and calls, prompt characters and tokens per mapping
   phase.

An entrypoint counts as traced when a boundary names a line from its handler through its registration
(route, consumer or mux line), within 3 lines. For a script run by cron or served as a page, that range
starts at the top of the file or its `__main__` block.

`tools/profile_mapping.py <repository>` is the offline companion. It shows the survey and triage packet
plan for any repository, with no model calls and no writes to the repository.
