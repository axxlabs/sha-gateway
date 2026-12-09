# Instructions for coding agents

Design notes: Axxlabs keeps the design specification privately. Code comments still cite its sections
("SPEC §5.2"); you don't need it, because the rules that matter are written here.
For a change in behaviour, say what changes and why (in the PR description, or to the user) before writing
code, then make the code match.

Rules:
- The gateway stores nothing and reads nothing: no database, no files, no logs with device ids, tags,
  certificates or frame contents, and it never parses an end-to-end box.
- It serves no web pages or scripts (only `/v1/*`, `/.well-known` and `/healthz`): the app is hosted elsewhere.
- Certificates only route. Never add a path where the gateway's word makes a computer trust a device.
- Push relay: only HTTPS endpoints of the known push services, no redirects (`sha_gateway/push.py`).
- `sha_gateway/protocol.py` and `sha_gateway/certs.py` are identical copies of the files in sha-local-llm.
  Change both repos together.
- Pricing for the hosted gateway isn't decided: billing stays off, no price is named anywhere, and nothing about
  it is built without being asked.
- `uv run ruff check . && uv run ruff format --check .` before every commit.

