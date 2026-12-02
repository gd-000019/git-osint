"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { loadEnvFile } = require("../lib/env");
const { createGitLabClient, runGitLabInvestigation } = require("../lib/gitlab");

loadEnvFile();

const liveRequested = /^(1|true|yes)$/i.test(process.env.LIVE_TESTS || "") || process.env.npm_lifecycle_event === "test:live";
const skip = liveRequested ? false : "set LIVE_TESTS=1 or run npm run test:live";

test("live GitLab repository gitlab-examples/nodejs returns public metadata, commits and emails", { skip, timeout: 120_000 }, async () => {
  const client = createGitLabClient();
  const report = await runGitLabInvestigation({ type: "repository", target: "gitlab-examples/nodejs", limit: 10, client });

  assert.equal(report.partial, false, `unexpected collection errors: ${report.errors.join("; ")}`);
  assert.deepEqual(report.errors, []);

  const repository = report.repositories.find(item => item.full_name === "gitlab-examples/nodejs");
  assert.ok(repository, "expected gitlab-examples/nodejs in the report");
  assert.equal(repository.url, "https://gitlab.com/gitlab-examples/nodejs");
  assert.equal(repository.visibility, "public");
  assert.deepEqual(repository.evidence, ["exact_repository_lookup"]);
  assert.equal(repository.relevance.level, "strong");
  assert.ok(repository.commits.length > 0, "expected public commit metadata");

  const associatedEmails = report.emails.filter(item => (item.repositories || []).includes("gitlab-examples/nodejs"));
  assert.ok(associatedEmails.length > 0, "expected at least one commit email tied to the repository");
  assert.ok(associatedEmails.every(item => item.evidence.some(evidence => evidence.repository === "gitlab-examples/nodejs")));
});
