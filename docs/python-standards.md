# Python standards

This project follows the [engineering conventions](https://github.com/sheepfling/yaml-include-merge/blob/main/AGENTS.md)
and [tool configuration](https://github.com/sheepfling/yaml-include-merge/blob/main/pyproject.toml)
of yaml-include-merge. Keep the SDK's Python 3.12 minimum, Hatchling build
and uv lockfile. Add a runtime dependency only when installed SDK code needs it.
Put development tools in the dev group.

## Data boundaries

- Validate external data where it enters the SDK. For SOAP, declare a response
  schema in `_responses.py` with firmware aliases and typed fields. Project the
  known fields, reject ambiguous duplicates and call `model_validate` before
  returning. A reader of `Lan` can rely on `address` being an IPv4 address
  and `dhcp` being a boolean.
- Use named Pydantic records for fixed fields shared across layers. Derive
  public read models from `Record` to validate defaults, forbid unexpected
  fields and prevent reassignment. Prefer tuples for immutable collections.
  Keep secrets out of diagnostics, serialized results and test fixtures.
- Use dictionaries for local parsing or genuinely variable keys such as a
  report indexed by operation name. Annotate both keys and values. Document
  what each means, including ordering and missing results where relevant,
  even for private helpers.
- Keep CLI, REST and MCP handlers thin. Share service results and serialize
  at the interface boundary. Add synthetic success and malformed-input tests
  whenever the firmware contract changes.

## Review and checks

Use conventional imports, explicit public exports, fully annotated functions,
Google-style docstrings and Ruff formatting at 120 columns. Explain structured
return values in the function docstring. Keep strict Pyright enabled.

Run `uv run --locked python -m scripts.ci` after the setup in the README.
The `quality` mode checks formatting, lint and types. The `tests` mode runs
offline pytest with branch coverage and an 80% combined coverage floor.
Both modes run by default. Live checks require a separate explicit invocation.
Build both distribution formats with `uv build --no-sources`.

## Public contracts

Declare a static `__all__` immediately after module imports. Re-export nested
SDK models and enums through `netgear` using their original definitions.
Keep shared value types independent of transports and services. The architecture
tests check exports and first-party import cycles in the flat SDK package.

Declare environment names once in `netgear.config`. Keep the API bearer token
process-only. Read it when starting the REST server. Router credentials use
`RouterConfig.load()`, with explicit overrides first, then literal dotenv
values, then the process environment.

Keep firmware lookup tables immutable and annotate module constants with
`Final`. The CLI owns a Typer application for command registration. Typer
reads option metadata directly from `Annotated`, so keep the `Insecure`
assignment in that form and check `netgear status --help` after editing it.

## Wireless validation

The SOAP reader accepts decimal channel text and case-insensitive automatic
selection. Python preview requests accept integer channels or the exact string
`"Auto"`. Omitted preferences preserve the current setting. Both paths check
the channel against its band. These bounds catch cross-band mistakes. They
do not establish which channels the router permits in its configured region.

## Blocking and asynchronous I/O

Edit the async workflows listed in `scripts/sync_client.py`. Run
`uv run --locked python -m scripts.sync_client` after edits and include
`src/netgear/_sync.py` with the source changes. CI repeats generation in
memory and compares the result with the checked-in file.

The generator translates selected I/O names and syntax into native HTTPX
calls before packaging. Keep domain models, parsing and request construction
in shared functions. Review changes to the generated code when adding new
I/O patterns. Test both paths with the same synthetic responses. Avoid
concurrent requests to a router unless its behavior has been verified.
