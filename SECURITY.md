# Security Policy

## Supported versions

Security fixes are provided for the latest code on the `main` branch. Please
make sure you are running the current version before reporting an issue.

## Reporting a vulnerability

**Please do not open a public issue for security vulnerabilities.**

Report vulnerabilities privately through GitHub's built-in
**private vulnerability reporting**:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability** (Private vulnerability reporting).
3. Fill in the advisory form with the details below.

> Maintainers: enable this once under **Settings > Security > Code security and
> analysis > Private vulnerability reporting**.

Please include:

- A clear description of the vulnerability and its impact.
- Steps to reproduce (proof of concept, request/response, or code).
- The affected component (route, template, model, config...) and version/commit.
- Any suggested remediation, if you have one.

## What to expect

- We aim to acknowledge a report within **72 hours**.
- We will work with you to confirm the issue and prepare a fix.
- We follow **coordinated disclosure**: please give us reasonable time to
  release a fix before any public disclosure. We will credit you in the
  advisory unless you prefer to stay anonymous.

## Scope

In scope: authentication and session handling, CSRF, access control (admin vs
player), flag submission logic, injection, and anything that lets a user gain
points, become King, or access data they should not.

Out of scope: issues that require a compromised admin account, self-inflicted
misconfiguration (weak `SECRET_KEY`, running with `FLASK_DEBUG=1` in
production), rate-limit tuning, or third-party dependencies without a
demonstrated impact on this project.
