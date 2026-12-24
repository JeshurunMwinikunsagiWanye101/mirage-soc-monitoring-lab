# Contributing — Mirage SOC Monitoring Lab

Thank you for your interest in this educational SOC lab. Contributions are welcome, provided they keep the project safe, synthetic and reproducible.

## Ground Rules

- **Synthetic data only:** never add real logs, real customer/banking data, real credentials, private keys, malware, exploit payloads or unauthorized scanning code.
- **No secrets:** do not commit `.env`, tokens, passwords or real personal information. Use `.env.example` placeholders.
- **Preserve the analyst workflow:** changes should strengthen collection → normalization → detection → triage → reporting, not turn the project into a static dashboard.
- **Keep architecture docs in sync:** update `docs/DESIGN.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md` or `docs/LIMITATIONS.md` when behavior changes.

## Development Workflow

```powershell
$env:PYTHONPATH="src"
python -m pip install -r requirements.txt
python -m pytest -q
python -m soc_lab.cli demo
```

1. Create a feature branch from `main`.
2. Add or update tests under `tests/` for every new parser, detection rule, API route or triage transition.
3. Run `python -m pytest -q` and the demo; update `evidence/` only with genuinely executed output.
4. Add detection rules declaratively in `config/detections.yaml` where possible; extend `src/soc_lab/detections.py` only for new rule semantics.
5. Follow existing module layout (`config`, `models`, `storage`, `ingestion`, `detections`, `triage`, `reports`, `auth`, `api`, `cli`) and use parameterized SQL, bounded inputs, Jinja2 autoescaping and role checks on mutations.
6. Open a clear pull request describing the change, tests run and any limitations.

## Reporting Issues

Include the Python version, exact command, expected vs. actual behavior, and (if relevant) a **synthetic** reproduction log. Never attach real telemetry or credentials.

## License

By contributing you agree that your contributions are licensed under the MIT License in `LICENSE`.
