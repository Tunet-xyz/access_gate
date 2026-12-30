# The `accessgate` command and editor support

`accessgate` checks policy files without writing any Python: in a terminal
while you draft them, and in CI before they ship. It is installed with the
package.

```text
accessgate validate FILE...
accessgate lint [--request-schema SCHEMA.json] [--ignore CODE]... [--strict] [--json | --sarif] FILE...
accessgate prove --invariants INVARIANTS.json [--request-schema SCHEMA.json] [--max-requests N] [--allow-unknown] [--strict] [--json] FILE...
accessgate test --policies FILE... --cases CASES.json [--request-schema SCHEMA.json] [--require-exercised] [--coverage] [--min-coverage PERCENT] [--json | --junit]
accessgate diff --old FILE... --new FILE... [--cases CASES.json] [--exact] [--request-schema SCHEMA.json] [--max-requests N] [--fail-on widened|changed] [--allow-unknown] [--json]
accessgate explain --policies FILE... --request REQUEST.json [--request-schema SCHEMA.json] [--json]
accessgate fingerprint [--json] FILE...
accessgate sign --private-key KEY.pem --key-id ID --output OUT [--set --sequence N ...] FILE...
accessgate verify --public-key PUB.pem --key-id ID [--minimum-sequence N] [--audience NAME] FILE
accessgate schema [policy|policy-file|cases|request-schema]
```

A policy `FILE` holds one `access_gate.policy.v1` object or a JSON array of
them ([policy format](policy-format.md)). A file named `-` is read from
standard input. Files are loaded with the library's own loader, so the command
accepts exactly what your application accepts.

| Exit status | Meaning |
| --- | --- |
| `0` | Success |
| `1` | The check failed: an invalid policy, a lint warning, a failing test case, an invariant that is not proved, or a signature or release that does not verify |
| `2` | A usage error, or input that could not be read |

Error messages name the file and the field. They never print a file's contents
or any key material.

`--request-schema SCHEMA.json` (*new after 1.2*) names a file that declares the
roles, attributes, resource kinds and actions of your application
([declaring what a request holds](request-schema.md)). `lint` then finds
misspelled names and comparisons that are never true, `test` fails a case whose
request does not conform, `prove` and `diff` leave such requests out, and
`explain` lists how the request differs.

## Validate

```console
$ accessgate validate policies.json
policies.json: 1 policy(ies) valid
```

Every problem in every file is reported, not just the first. Two policies with
the same name across the files are refused.

## Lint

`validate` says a file is well formed. `lint` reads what the policies say and
reports mistakes that hold for every request, without one being supplied:

```console
$ accessgate lint policies.json
policies.json: 'finance_reads_reports' at condition.left: warning: unresolvable-path: subject.department can never resolve. A request carries subject.id, subject.authenticated, subject.roles, subject.attributes. Did you mean subject.attributes.department?
policies.json: 'finance_reads_reports': warning: condition-never-matches: The condition can never match, so the policy denies every request for 'report.read'.
policies.json: 'no_archived_edits': note: deny-rule-skips-unknown: This deny rule abstains when its condition cannot be evaluated, so a request with a missing or malformed attribute passes it. Use on_indeterminate deny unless that is intended.
policies.json: 'no_archived_edits': warning: action-never-allowed: Only deny rules apply to 'report.edit': no policy can allow it, so every request for it is denied.
2 policy(ies) checked: 3 warning(s), 1 note(s)
```

Give every policy file of the set in one run: policies are also compared with
each other. A **warning** is something that cannot do what it was written to
do, and makes the exit status `1`. A **note** is a choice to review that may
well be intended; it changes the exit status only with `--strict`.
`--ignore CODE` leaves a code out, and `--json` prints the findings as an
object. `--sarif` (*new after 1.2*) prints them as a SARIF 2.1.0 log, which
code-scanning tools read: each finding names its code as the rule, the file,
and the policy. A policy file has no line numbers for a finding, so a result
points at the file. The codes, and what the analysis can and cannot see, are in
[testing and explaining policies](testing-policies.md#checking-policies-without-a-request).

No finding does not mean the policies are right. Lint finds what is true of
every request; whether the right people are allowed is what test cases show.

A name is only checked when the command knows which names there are:

```console
$ accessgate lint --request-schema requests.schema.json policies.json
policies.json: 'legal_hold' at condition.left: warning: undeclared-attribute: The request schema declares no resource.attributes.legl_hold. Did you mean resource.attributes.legal_hold?
policies.json: 'legal_hold': warning: condition-never-matches: The condition can never match, so the policy has no effect.
2 policy(ies) checked: 2 warning(s), 0 note(s)
```

## Prove

`lint` finds mistakes nobody stated; `prove` checks the rules you state. An
invariants file names decisions that must hold for every request, and each
invariant is answered proved, violated with a request that breaks it, or
unknown:

```console
$ accessgate prove --invariants invariants.json policies/*.json
'only admins delete': proved for every request (2 of 4 case(s) apply).
  assuming: Attributes that are compared with each other, and the items of lists among them, are text, numbers, booleans or null.
1 invariant(s) over 2 policy(ies): 1 proved, 0 violated, 0 unknown
```

The exit status is `1` when an invariant is violated or unknown.
`--allow-unknown` passes an invariant that could be neither proved nor
broken, `--strict` fails one that is proved only because it applies to no
request, `--max-requests N` bounds the work, and `--json` prints the report
with every counterexample. The file format, what can be proved and what a
proof does not cover are in
[Proving a rule for every request](policy-proofs.md).

## Test

A cases file is a table of requests and the decision each must get:

```json
{
  "cases": [
    {
      "name": "finance reads",
      "subject": {"identifier": "user-1", "attributes": {"department": "finance"}},
      "action": "report.read",
      "expect": "allow",
      "policy": "finance_reads_reports"
    },
    {
      "name": "sales does not",
      "subject": {"identifier": "user-2", "attributes": {"department": "sales"}},
      "action": "report.read",
      "expect": "deny"
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `subject` | Required. `identifier` (required), `authenticated` (default `true`), `roles`, `attributes` |
| `action` | Required |
| `expect` | Required: `"allow"` or `"deny"` |
| `resource` | `kind` (required), `identifier`, `attributes` |
| `context`, `action_attributes` | Objects, as your application passes them |
| `policy` | The name of the policy that must make the decision |
| `name` | Shown when the case fails |

An unknown field is an error, so a typo such as `"expects"` cannot turn a case
into one that checks nothing.

If the second case expected `"allow"`, it would fail:

```console
$ accessgate test --policies policies.json --cases cases.json
2 case(s), 1 failure(s).
Case 2 (sales does not): expected allow, but the request was denied: The attribute condition did not match.
  DENY report.read: The attribute condition did not match. [finance_reads_reports]
    deny           finance_reads_reports: The attribute condition did not match.
```

A failure shows what every policy did with the request. `--require-exercised`
also fails when no case made some policy allow or deny, so a new policy cannot
ship untested. `--json` prints the report as JSON.

`--coverage` (new after 1.2) adds which conditions inside the policies no case
made match, or no case made not match, and `--min-coverage PERCENT` also fails
below that percentage. With only the first case of the table above:

```console
$ accessgate test --policies policies.json --cases cases.json --min-coverage 80
1 case(s), 0 failure(s).
Coverage: 1 of 2 point(s) (50.0%) from 1 case(s).
finance_reads_reports: 1 of 2
  /condition (subject.attributes.department eq literal): always matched
No case left out an attribute these policies compare, so what they do when one is missing is untested: finance_reads_reports.
Coverage is below the required 80%.
```

With `--json` the report gains a `coverage` object. What a point is, and what
the percentage does not tell you, is in
[testing and explaining policies](testing-policies.md).

`--junit` (*new after 1.2*) prints a JUnit XML report instead, with one test
for each case, so a CI system lists the failing cases by name with their
decision trace. With `--require-exercised` each policy no case exercised is a
failed test, and with `--min-coverage` the percentage is one. The exit status
is the same as without it.

The command runs `access_gate.testing.run_policy_cases`; see
[testing and explaining policies](testing-policies.md) for the Python form.

## Diff

*New after 1.2.* `diff` answers the question a reviewer of a policy change
has: which requests does this decide differently? It answers in two ways.

**For every request**, when no cases are given. For each action either set
names, and once for every other action, it says whether the new policies are
equivalent to the old ones, wider (they allow a request the old ones deny),
narrower (they deny one the old ones allow) or incomparable (both), and
prints a real request for each difference:

```console
$ git show main:policies.json > old.json
$ accessgate diff --old old.json --new policies.json
Changed: admins_delete.
0 case(s): 0 newly allowed, 0 newly denied, 0 decided by another policy.
Action 'document.delete': wider.
  newly allowed:
    {"action": "document.delete", ..., "subject": {..., "roles": ["lead"]}}
For every request, the new policies allow requests the old ones deny, and deny none the old ones allow (1 of 2 action(s) are decided alike for certain, counting every action no policy names as one).
```

A rewrite that decides the same is reported as equivalent, with no cases
written. The comparison is of allow and deny, not of which policy decided.
It rests on the same analysis as [`prove`](policy-proofs.md): where the
policies hold something that is not worked out for every request (a custom
operator, two lists compared as one value), the action is reported
"as far as it was checked" with the reason, and never as equivalent for
certain. A difference that is printed is always real. An `assuming:` line
states what "alike" takes for granted, as it does for `prove`.
`--max-requests N` bounds the work for one action, and `--request-schema`
compares the two sets only for requests that conform to the schema.

**For your cases**, with `--cases`. It decides every case with the old
policies and with the new ones and prints the cases whose decision changed
(add `--exact` to compare every request as well):

```console
$ git show main:policies.json > old.json
$ accessgate diff --old old.json --new policies.json --cases cases.json
Changed: finance_reads_reports.
3 case(s): 1 newly allowed, 0 newly denied, 0 decided by another policy.
Case 2 (audit reads): was denied (finance_reads_reports: The attribute condition did not match.), now allowed (finance_reads_reports: The attribute condition matched.)
```

| A case is | Meaning |
| --- | --- |
| newly allowed | Denied by the old policies, allowed by the new ones: the change widens access |
| newly denied | Allowed before, denied now: someone loses access |
| decided by another policy | The same outcome, from another policy or from none. A renamed policy shows here |

The first lines name the policies added, removed and changed (by fingerprint),
and say when the policies both sets hold are in another order. The cases file
is the one `accessgate test` reads. What a case expects is not looked at here:
`test` checks the new policies against the expectations, `diff` shows what
changed since the old ones.

The exit status is `0` whatever differs. `--fail-on widened` exits with `1`
when a request is newly allowed, and `--fail-on changed` when one is newly
allowed or newly denied, so CI can stop a change that widens access until it
was reviewed. In the comparison of every request, `--fail-on` also fails when
such a difference could not be ruled out; `--allow-unknown` passes that.
`--json` prints the same report with both decision traces of every changed
case, which hold names and reasons and never attribute values, and under
`every_request` the comparison of every request with its example requests.

Cases that are decided alike show only that. They do not show that the two
sets are equivalent: a request you did not write a case for can still be
decided differently, which is what the comparison of every request is for.
For real traffic, run the new set in shadow
([shadow evaluation](abac.md#shadow-evaluation)).

The command runs `access_gate.testing.compare_policy_sets` and
`access_gate.proofs.compare_exactly`, which also compare engines that hold
policies written in code.

## Explain

```console
$ accessgate explain --policies policies.json --request request.json
DENY report.read: The attribute condition did not match. [finance_reads_reports]
  deny           finance_reads_reports: The attribute condition did not match.
```

`REQUEST.json` is one request with the same fields as a case, without `expect`,
`policy` and `name`. The exit status is `0` whether the request is allowed or
denied: this is a diagnostic, not a check.

## Fingerprint

```console
$ accessgate fingerprint policies.json
sha256:2009a1646eb087ba48df2e6f04800d8c9e3a665529c6d89ca82dde7b4e60b6ff  policy set of 1, in this order
sha256:8199e488b727ddbd0086fb519669b8fe0faf8360c022696119c92c91fe5df8d7  finance_reads_reports
```

The first line is the fingerprint of the whole set in the order given, which is
the `policy_set_id` the engine puts in decision metadata. Compare it with what
production reports to confirm which policies are live.

## Sign and verify

Signing needs the `signing` extra, which installs `cryptography`:

```bash
pip install "AccessGate[signing]"
```

The command signs with one Ed25519 key in an unencrypted PEM file. Create a key
pair with OpenSSL:

```bash
openssl genpkey -algorithm ed25519 -out release.key
openssl pkey -in release.key -pubout -out release.pub
```

Sign the files as one policy set, a numbered release that expires:

```console
$ accessgate sign --private-key release.key --key-id release-2027 \
    --set --sequence 12 --expires-in 2592000 --audience billing-api \
    --output policies.signed.json policies.json
policies.signed.json: signed policy set written
  key id       release-2027
  algorithm    ed25519
  fingerprint  sha256:2009a1646eb087ba48df2e6f04800d8c9e3a665529c6d89ca82dde7b4e60b6ff
  sequence     12
  ...
```

Verify it where it is deployed:

```console
$ accessgate verify --public-key release.pub --key-id release-2027 \
    --minimum-sequence 12 --audience billing-api policies.signed.json
policies.signed.json: signed policy set verified
  key id       release-2027
  ...
```

`--minimum-sequence` is the sequence of the release you last accepted (`0`
before the first). It is required for a policy set, because without it an
older release, validly signed, could be put back:

```console
$ accessgate verify --public-key release.pub --key-id release-2027 \
    --minimum-sequence 13 --audience billing-api policies.signed.json
policies.signed.json: The signed policy set is older than the minimum accepted sequence.
```

Without `--set`, `sign` writes a single signed policy, which has no sequence or
expiry. `verify` refuses a single signed policy when `--minimum-sequence` or
`--audience` is given, so it cannot stand in for a release.

What the command does to protect the key:

- The key is read from a file. It is never accepted on the command line or from
  standard input, and never printed.
- Only Ed25519 keys are accepted, and `verify` accepts only the algorithm
  `ed25519` and the one key id you name.
- `sign` does not overwrite an existing output file unless you pass `--force`.

The command does not manage keys. Keep the private key where only your release
process can read it: a CI secret written to a temporary file, or a key
management service. If your keys live in a KMS or HSM, or you sign with a
hybrid post-quantum signature, implement `PolicySigner` in Python instead
([policy format](policy-format.md)); the application loads either with
`loads_signed_policy_set`.

## In CI

```yaml
- run: pip install AccessGate
- run: accessgate validate policies/*.json
- run: accessgate lint --request-schema requests.schema.json policies/*.json
- run: accessgate prove --invariants invariants.json --request-schema requests.schema.json policies/*.json
- run: accessgate test --policies policies/*.json --cases cases.json --request-schema requests.schema.json --require-exercised --min-coverage 90
# For a CI system that shows test reports and code-scanning results:
- run: accessgate test --policies policies/*.json --cases cases.json --junit > policy-tests.xml
- run: accessgate lint policies/*.json --sarif > policy-lint.sarif
# On a pull request: what the change does to the requests you test with,
# and whether it widens access for any request at all.
- run: git show origin/main:policies/policies.json > /tmp/old.json
- run: accessgate diff --old /tmp/old.json --new policies/policies.json --cases cases.json
- run: accessgate diff --old /tmp/old.json --new policies/policies.json --fail-on widened
```

## Editor support

AccessGate ships JSON Schemas so an editor can complete field names, show the
allowed values, and underline mistakes while you type.

| Schema | Describes | Print it |
| --- | --- | --- |
| `policy` | One policy object | `accessgate schema` |
| `policy-file` | What the command reads: one policy, or an array | `accessgate schema policy-file` |
| `cases` | A cases file for `accessgate test` | `accessgate schema cases` |
| `request-schema` | The file for `--request-schema` and `RequestSchema` (new after 1.2) | `accessgate schema request-schema` |

Each schema is one file with no references to other files, so it also works
offline. Write them next to your policies:

```bash
mkdir -p .schemas
accessgate schema policy-file > .schemas/accessgate-policy-file.json
accessgate schema cases > .schemas/accessgate-cases.json
accessgate schema request-schema > .schemas/accessgate-request-schema.json
```

**Visual Studio Code.** In `.vscode/settings.json`:

```json
{
  "json.schemas": [
    {"fileMatch": ["policies/*.json"], "url": "./.schemas/accessgate-policy-file.json"},
    {"fileMatch": ["cases.json"], "url": "./.schemas/accessgate-cases.json"},
    {"fileMatch": ["requests.schema.json"], "url": "./.schemas/accessgate-request-schema.json"}
  ]
}
```

**JetBrains IDEs.** Settings, Languages & Frameworks, Schemas and DTDs, JSON
Schema Mappings: add each schema file and the file pattern it applies to.

**Any editor that reads `$schema`.** A cases file and a request schema may name
their schema; the command ignores the key:

```json
{"$schema": "./.schemas/accessgate-cases.json", "cases": []}
```

A policy file may not: a policy document accepts no unknown fields, because its
fingerprint and signature cover every byte of meaning in it. Map policy files
by file name instead.

The schemas describe structure. The command and the loader also check what a
schema cannot express, such as operator arity and size limits, so keep
`accessgate validate` in CI.
