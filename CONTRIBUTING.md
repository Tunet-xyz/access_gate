# Contributing to AccessGate

Issues and pull requests are welcome; the issue templates ask for the details
we need. For a vulnerability, use the private reporting route in
[SECURITY.md](SECURITY.md) instead of a public issue. Everyone taking part is
expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

Fork the repository and make your change on a branch of your fork. Keep it
focused, explain its behavior and compatibility impact, update the relevant
docs, and include appropriate test evidence. Commit under your own name and
email. Never submit credentials, customer data, or production examples.
Contributions are provided under the repository's [MIT license](LICENSE);
preserve copyright and third-party license notices.

The owner (`@bezu-1`) reviews and approves external changes before merge.
New commits invalidate previous approval. Workflow, release, and agent
configuration (`.github/`, `.claude/`, `AGENTS.md`, `CLAUDE.md`) receive the
same owner review as application code.

Issues, pull requests, comments, and mentions never start workflows or
maintainer automation, and never grant access to release credentials. CI does
not run automatically on pull requests: only the owner starts the manual
workflows, so include the commands you ran locally and their results. Do not
ask an automated agent to approve or merge its own work.

The tests of resource filters use SQLite. After a change to one of the two
database adapters, run them on PostgreSQL and on MySQL or MariaDB too: name an
empty database in `ACCESS_GATE_TEST_DATABASE`, as `tests/conftest.py` shows, and
run `python -m pytest tests/test_filtering_databases.py
tests/test_filtering_related.py tests/test_filtering_collations.py`. The tests
make tables there and drop them. On MySQL or MariaDB leave the database its
default collation, which is the one that compares text loosely.

The filters for Qdrant, Chroma, MongoDB, Elasticsearch and OpenSearch are tested
on models of these stores. After a change to one of them, or to its model in
`tests/document_stores.py`, run `python -m pytest
tests/test_filtering_documents.py` on the store itself: name its address in
`ACCESS_GATE_TEST_STORES`, as that file shows. The tests make collections and
indexes named `access_gate_tests` there, so use a store that holds nothing you
need.

See [VERSIONING.md](VERSIONING.md) for the common versioning and release policy
and the README's development instructions for this package's local checks.
