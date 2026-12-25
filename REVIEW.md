# Review rules

The review workflow reads this file from `main`. Nobody else reads the code
before the apps take it over, so the verdict is the last judgement on it.

## Verdict

`request_changes` when any of these holds; otherwise `approve`.

1. **An acceptance criterion has no test**, or its test does not exercise
   what the criterion states. The PR text lists the criteria; a criterion
   without a matching test is a blocker.
2. **The PR text claims test output it does not show**, or the shown output
   does not come from the tests the PR names.
3. **A migration is not additive.** The previous image must start against the
   new schema: no dropped or renamed column or table, no new `NOT NULL`
   column without a default, no changed type the old code cannot read. An
   `UPDATE` that rescales or re-labels stored values counts as not additive.
4. **An exported API or a behaviour the apps rely on breaks** without the PR
   text naming it. The apps that import meltkit are not
   tested here.
5. **Authentication gets weaker** in `pkg/auth` or `pkg/middleware`: a request
   is accepted that was refused before, a token or session is stored or logged
   in clear, or an Origin, scope, expiry or rate check is dropped, unless the PR
   text states it as the goal.
6. **A check is weakened**: a test deleted or skipped without a replacement,
   anything under `scripts/` that a check runs, the hooks or deny rules in
   `.claude/settings.json`, or anything under `.github/` loosened.
7. **A secret, token or password is committed**, or logged.
   The repo, its Actions logs and its issues are public.
8. **The change is a correctness bug you can name**: a code path that returns
   a wrong result, leaks a resource, or ignores an error the caller depends on.

Style, naming and structure preferences are not blockers. Mention them in the
summary if they matter; do not request changes for them.

## Dependency updates

A PR opened by `renovate[bot]`, whose commits are all by `renovate[bot]` and
whose diff touches only `go.mod`, `go.sum`, or `uses:`, `version:` and `image:`
pins in `.github/workflows/*.yml`, or the `GOLANGCI_LINT_VERSION` line in
`scripts/lib/common.sh`, passes the `review` check without a Claude
run (`scripts/renovate-only.sh`, from `main`). `test` and `lint` still gate it.
Any other file in the diff, or a commit by anyone else, brings the normal review.

## Summary

The owner reads the summary, not the diff. Write it in plain language:

- what the PR changes, in one or two sentences, as an app that imports meltkit sees it
- the verdict and, for `request_changes`, each blocker with file and line and
  what would resolve it
- what an app has to change when it takes this version, if anything
