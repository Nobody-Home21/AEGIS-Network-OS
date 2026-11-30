# Documentation versioning, source evidence and release maintenance

## Documentation status

This `Docs/` tree is a **UX7 companion documentation package**, produced from the UX7 source code, its current release notes and authoritative embedded UI. It is not a binary/ISO and does not modify the referenced production appliance. The documentation folder intentionally lives in a standalone ZIP so it can be reviewed without invalidating the signed-by-hash source archive.

## Version lock

- Target source: `AEGIS-M38-HF3-UX7-SOURCE-FULL.zip`.
- OS identity: 0.6.6; release sequence 606; state generation 4.
- Revalidate this entire documentation set when the user-facing CLI grammar, API route list, form fields, build script or state schema changes.
- A source path in a footer is a verification pointer, not evidence that live hardware has passed deployment tests.

## Editorial conventions

Use **CLI (implemented)** only for real `src/router_cli.rs` verbs; use **API** for typed authenticated endpoint operations and **GUI** for frontend workflows. Shell examples are wrapped in `sh` code blocks; JSON fragments that are **not full API payloads** are explicitly labeled. Never publish secrets, private keys, build-server account identifiers or public IPs from real deployments.

## Add new feature documentation

1. Locate the Rust type/validator, server endpoint, frontend UI and associated tests.
2. Write a task-based guide: prerequisites, GUI path, exact CLI/API method, successful readback, rollback and troubleshooting.
3. Add a source code pointer in the last line and a link from `Docs/README.md`.
4. Validate sample JSON syntax, internal links and whether each command is actually accepted by the parser.
5. Update the capability matrix, CLI reference, API index and known limitations.
6. If inserting into a cryptographically inventoried source tree, create a **new inventory and matching builder**; do not weaken hash checks to add documentation.

## Audit note

This companion material contains commands that are **representative**, not executed against a live target. Sites must substitute their real stable interface IDs, prefixes, provider credentials, certificate chains, revisions and approved security policies.

---

**UX7 implementation references:** `README-M38-UX7.md`, `src/main.rs`, `src/router_cli.rs`, `src/control.rs`.
