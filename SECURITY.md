# Security

Tenun is experimental and hasn't had an independent security audit.

Please don't open a public issue for a vulnerability. Use **Report a vulnerability** on this repository's **Security** tab, and include the steps to reproduce it.

Getting past `tenun verify` or the hub's token checks, forging a grant, or using a revoked or expired one counts as a vulnerability. Skipping local hooks with `--no-verify`, or one agent reading another's key while running as the same OS user, is a [known limit](docs/HOW_IT_WORKS.md#limits-say-these-out-loud).
