# Comet development

This is the new independent Comet repository. Development is authorized.
Preserve all original skills under skills/; place execution adaptations in comet/skills.py.
Never access or import the old scanner's state or reports.
Never log credentials or commit .env files.
All test model calls MUST use composer-2.5, enforced by COMET_TEST_ONLY_COMPOSER=1.
Use offline tests first. Paid tests must be small and bounded, on examples only.
Never perform live attacks or edit a user's scan target.
Resume must preserve completed actions, evidence and findings.
