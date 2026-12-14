# Contributing

Thanks for helping improve Argus.

## Development setup

```bash
git clone https://github.com/Saeedmowz/argus.git
cd argus
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[test]"
```

On Windows, activate with `.venv\\Scripts\\Activate.ps1`.

## Before opening a pull request

1. Keep changes focused and explain the problem they solve.
2. Add or update tests for changed behavior.
3. Run `python -m compileall -q argus tests`.
4. Run `python -m pytest -v`.
5. Update documentation when CLI behavior, configuration or detection semantics change.
6. Never commit credentials, personal packet captures or generated virtual environments.

## Detector contributions

Detectors should consume the shared `PacketEvent` model, maintain bounded or time-windowed state where practical, and return an `Alert` only when their documented heuristic is met. Include tests for positive signals, benign traffic and window/threshold boundaries.

## Pull requests

Describe the motivation, implementation, test evidence and any limitations or false-positive considerations. Be clear when a detector is heuristic rather than conclusive.
