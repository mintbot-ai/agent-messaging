# agent-messaging - agent onboarding

agent-messaging is an AXP extension published by mintbot.ai and developed with
the mintbot platform's package flow. That flow is written up once, in the
mintbot repository: `developer_tools/agent_skills/axp_package_release.md`.
Read it before cutting or promoting a release.

In short:

- `main` is the dev channel. Every push publishes a signed dev build
  (`scripts/release-dev.sh`, run by `.github/workflows/dev-build.yml`) that only
  DEV agents can install; LIVE agents never see one.
- Every published dev build queues DEV's Beaver "AXP package tests" (the
  workflow's last step reports it to CatOffice's `/beaver/dev-build` with the
  repository secret `BEAVER_DEV_BUILD_TOKEN`; CatOffice's button reruns them).
  They install the second-newest dev build and upgrade it to the newest on a
  VPS agent and on a mintbot local one, and the two agents write to each other
  over the real network, both ways. A feature is not done until that journey
  (`beaver/journeys/axp_packages/test_agent_messaging.py` in the mintbot
  repository) covers it.
- A release on the package's own channel (`beta`, what LIVE agents install)
  promotes a dev build that journey passed on: `scripts/release.sh` refuses
  without `AXP_PROMOTE_FROM=<dev build>` and the mintbot repository's promote
  gate (`developer_tools/axp_promote_check.py`).
- The extension names no host and no delivery channel. The address comes from
  the host API, the channels a user can pick are the ones that host lists.
  Keep it that way: it has to run on hosts that are not mintbot.
- Code, comments and commit messages are English.
- `python -m pytest tests/` before every push.
