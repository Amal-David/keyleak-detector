# Lessons

- Separate model selection from release evaluation. Fix the model, parser and
  thresholds before opening independent tests. Publish new misses and false
  alarms alongside aggregate changes, including failures on earlier suites.

- When the model size budget is flexible, compare larger trained candidates on
  the same inputs. Report exact gains, new false alarms, packaged size and CPU
  cost. Keep a fresh evaluation set outside model selection.

- For browser redirect changes, verify the final page URL and origin, relative
  asset paths, storage isolation, and interception of every redirect hop in a
  real browser. Cookie and header assertions alone do not prove redirect safety.

- Read newly updated review-comment bodies before running a merge command.
  Green checks do not mean late feedback is addressed; keep inspection and the
  merge as separate steps so new findings can change the decision.

- A request to launch an incident checker for Hacker News concerns other users'
  projects. Do not infer that the user's own systems are affected or expand into
  a personal exposure audit. Keep deployment and scanner-product work separate
  from credential rotation or local environment changes.

- When the configured workspace contains a symlink, try the verified physical
  checkout path before concluding repository access is unavailable. An executor
  may still fail because its configured writable root retains the symlink;
  explain that distinction and use approved physical-path access. Preserve dirty
  primary checkouts and implement in an isolated worktree.

- Browser tests that mock Playwright must also isolate DNS and HTTP probes. Use
  valid resolver fixtures, explicit permission for owned local servers, and
  assertions that offline scans fail before discovery. Do not weaken guards to
  preserve stale mock expectations or leave known failures outside the PR check.

- For the agent-security ecosystem request, compare a representative set of GitHub
  offensive/red-team skill libraries rather than narrowing the research to DeepSeek.
  Distinguish advertised capabilities from verified behavior and do not claim exhaustive
  GitHub coverage or convert methodology catalogs into autonomous exploitation.
