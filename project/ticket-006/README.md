# Ticket 006: Add CLI --version introspection

- **ID**: ticket-006
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-26

## Goal and scope

Add `--version` introspection to `wellmanifest-registry` (`src/wellmanifest_registry/cli.py`) reporting source `__version__` and installed distribution metadata (`PYTHON-DIST-002`).

## Acceptance criteria

- [x] AC-01: `wellmanifest-registry --version` exits 0 and reports source `__version__` and installed metadata.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
