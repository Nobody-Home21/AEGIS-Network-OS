# Documentation verification and coverage

- UX7 source directory: `/mnt/data/aegis_ux7/aegis-network-os` (reviewed in the authoring environment)
- Source-registered API routes: **82** (+ 1 dynamic `actions/{id}/{action}` template).
- Native router-style parser menus: **36** nonroot menus.
- GUI sidebar entries (including repeated entry points): **42**.
- Parsed typed Rust public structures: **17**.
- Topical manuals/refs/playbooks: **73** excluding the `README.md` and `ABOUT.md`.
- Every document is Markdown with plain-text relative links and fenced command examples.
- This static validation checks internal links, code fences, headings and implementation file references. It does **not** execute privileged CLI commands, authenticate to an appliance, validate API request bodies against a live server, or run real WAN/NAT/UTM tests.

## Important source-to-documentation boundaries

1. UI page IDs and parsed CLI menus are not proof that every feature is editable via CLI.
2. The API index records a bounded allowlist of routes, not exhaustive request/response JSON schemas.
3. Rust source field types may serialize with defaults/aliases and are not complete input payloads.
4. UX7 installation qualification must be performed on the compiled release using the acceptance checklist.
5. If a guide example differs from source behavior, prefer the versioned code and raise a documentation correction.

## Self-audit

- Validation issues detected before packaging: **0**

