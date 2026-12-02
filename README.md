# Git-OSINT — GitHub / GitLab Public Intelligence CLI

Static, API-based collection of public repository, user, commit-email, domain and phishing-related evidence. Requires Node.js 20.6 or newer. No third-party packages are required.

## Getting started

1. Verify Node.js: `node --version`
2. Copy the project files or clone the repository.
3. (Optional) create a `.env` file:

```dotenv
GITHUB_TOKEN=optional_public_api_token
GITLAB_TOKEN=optional_public_api_token
GITLAB_URL=https://gitlab.com
```

Tokens increase rate limits and enable search capabilities. Unauthenticated public queries are supported where the API permits.

## Install

No runtime dependencies. Tests use the built-in Node test runner:

```bash
npm test
```

## Commands

```bash
# GitHub
node github-osint.js domain <domain> [keyword]
node github-osint.js user <username>
node github-osint.js repository <owner/repository>
node github-osint.js email <email>

# GitLab
node gitlab-osint.js domain <domain> [keyword]
node gitlab-osint.js user <username>
node gitlab-osint.js repository <owner/repository>
node gitlab-osint.js email <email>
```

## Options

- `--folder <path>` — output root (default: `OUTPUT`)
- `--limit <number>` — max results per category (1-100, default: 20)
- `--json` — print the JSON intelligence summary to stdout
- `--include-all` — GitHub only: include repositories scoring below 50 in results
- `--include-bots` — GitHub only: include bot and `noreply` email addresses in results
- `--help` — display help

## Ready to run

```bash
node github-osint.js email user@example.com --json
node gitlab-osint.js email user@example.com --json
node gitlab-osint.js repository user/repository
```

## Limitations

- Only public data exposed by official GitHub/GitLab APIs is queried.
- GitLab has no global author-email commit search; the GitLab email flow chains public account → public project → contributors → commits.
- If public account discovery returns no results, the tool reports the discovery limitation instead of asserting that no associated repositories exist.
- Commit names and emails are user-configured metadata, not verified identities.

## Tests

```bash
npm test
npm run test:live   # real public GitLab check against gitlab.com/gitlab-examples/nodejs
```

`test:live` hits the public GitLab API. Set `GITLAB_TOKEN` in `.env` to avoid anonymous rate limits. The regular `npm test` suite stays offline and deterministic.
Hey mimo use the memory to bring back the command since i losted the changes we made. we need to readd the gitlab-osint.js email search. Command: 
 node gitlab-osint.js email user@example.com