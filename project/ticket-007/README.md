# Ticket 007: Add goal.yaml lifecycle manifest

- **ID**: ticket-007
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Add `goal.yaml` declaring `versioning.files` (`pyproject.toml:version`, `src/wellmanifest_registry/__init__.py:__version__`) and `strategies.python.publish_enabled: false` (`PYTHON-GOAL-001`).

## Acceptance criteria

- [x] AC-01: `wellman check` no longer emits `PYTHON-GOAL-001`, and `./project/governance-check.sh --base origin/main --no-cache` exits 0.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
