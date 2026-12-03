# Security Policy

## Supported versions

Only the latest commit on the default branch (`main`) receives security fixes. There are no maintained older releases.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately in one of these ways:

1. Use **Report a vulnerability** under the **Security** tab of this repository.
2. Email [security@eduolihez.com](mailto:security@eduolihez.com).

Include what you found, how to reproduce it, and the impact you see. Do not scan domains you do not own or have written permission to test while reproducing an issue.

I aim to acknowledge reports within 72 hours and to share a fix or a plan within 14 days. I will credit you in the fix unless you prefer to stay anonymous.

## Scope

- **In scope:** the code in this repository. That includes the scope guard, the ownership verification for active mode, the prompt-injection defences, the report validator and the API. A bypass of the ethical-use or ownership checks counts as a vulnerability.
- **Out of scope:** Ollama, the OSINT services Vigía queries and the target domains you scan.
