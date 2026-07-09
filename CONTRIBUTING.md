# Contributing to THE ARENA

Thanks for your interest in improving THE ARENA! Contributions of all kinds are
welcome: bug fixes, features, documentation, and tests.

## Ground rules

- Be respectful. This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- For **security vulnerabilities**, do not open a public issue. Follow the
  [Security Policy](SECURITY.md) instead.
- Open an issue to discuss a significant change before you start, so we can
  agree on the approach.

## Development setup

```bash
git clone <your-fork-url>
cd "THE ARENA"
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python seed.py                                 # creates admin/admin
FLASK_DEBUG=1 PORT=5000 python app.py          # dev server with auto-reload
```

By default the app uses local SQLite (in `instance/`). No external service is
required for development.

## Making changes

1. Create a branch from `main`: `git checkout -b feature/short-name`.
2. Keep changes focused; one logical change per pull request.
3. Match the existing code style:
   - Python: PEP 8, 4-space indent, keep the existing comment style.
   - Use only ASCII punctuation. **Do not use the em dash character**; use a
     regular hyphen `-`.
   - Templates: keep forms CSRF-protected with `{{ csrf_field() }}`.
4. Verify your change by running the app and exercising the affected flow
   (login, submission, admin action, scoreboard...).
5. Update documentation (`README.md`) when behavior or configuration changes.

## Pull requests

- Target the `main` branch.
- Describe **what** changed and **why**, and how you tested it.
- Link any related issue.
- Make sure the app still starts (`python app.py`) and the pages render.

## Commit messages

Write clear, imperative messages, e.g. `Add first-blood bonus to scoreboard`.
Group related work into meaningful commits.

## License of contributions

THE ARENA is released under the
[PolyForm Noncommercial License 1.0.0](LICENSE). By submitting a contribution,
you agree that it is provided under the same license, and that the maintainers
(BUG|PWN Team) may distribute it as part of the project. Do not submit code you
are not allowed to license this way.
