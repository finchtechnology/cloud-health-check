# project-name

<!-- Template for Finch demo repos. Replace every placeholder, keep the section order, and delete these comments. -->

One sentence on what this repo shows.

## Problem

<!-- The problem in a client's words, two to four sentences. -->

> "We ..."

## Architecture

```mermaid
flowchart LR
    dev[Engineer] -->|pull request| gh[GitHub Actions]
    gh -->|OIDC| cloud[Cloud account]
    gh -->|plan comment| pr[Pull request]
```

## What it does

<!-- Short bullet list of what the code does, in plain terms. -->

-

## Key decisions

<!-- Three to five decisions, each with why. -->

1. **Decision.** Why.
2. **Decision.** Why.
3. **Decision.** Why.

## How to run it

<!-- Prerequisites, then the exact commands. Account and subscription IDs are inputs, never committed. -->

```bash
terraform init
terraform plan
```

## Cost and teardown

<!-- Expected cost in the sandbox and anything optional that adds cost (off by default). -->

Tear everything down at the end of the session:

```bash
terraform destroy
```

## Status

Reference implementation, built in a sandbox.

---

Built in a sandbox. Want this in your environment? Finch delivers it as a fixed-scope project. [finchtechsolutions.com](https://finchtechsolutions.com)
