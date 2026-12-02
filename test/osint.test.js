"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { parseCli, outputDirectory, dedupeEmails, dedupeRepositories, extractObservables, inspectContent, sizeFactor, isBulkDataPath, usage } = require("../lib/common");
const { createRequester, ApiError } = require("../lib/http");
const { runGitHubInvestigation } = require("../lib/github");
const { runGitLabInvestigation } = require("../lib/gitlab");
const { buildPrimaryResults, writeReport } = require("../lib/report");
const collectedAt = "2026-11-12T12:00:00.000Z";
const githubRepo = {
  id: 1, name: "repo", full_name: "owner/repo", html_url: "https://github.com/owner/repo",
  owner: { login: "owner" }, private: false, visibility: "public", description: null,
  homepage: null, created_at: collectedAt, updated_at: collectedAt, pushed_at: collectedAt,
  archived: false, fork: false, default_branch: "main"
};
const gitlabProject = {
  id: 2, name: "repo", path_with_namespace: "owner/repo", web_url: "https://gitlab.com/owner/repo",
  namespace: { full_path: "owner" }, visibility: "public", description: null, website_url: null,
  created_at: collectedAt, last_activity_at: collectedAt, archived: false, default_branch: "main"
};

function githubClient({ failSearch = false, includeRepo = true } = {}) {
  return {
    authenticated: true,
    async list(endpoint, params) {
      if (failSearch && endpoint.startsWith("/search/")) throw new Error("rate limited");
      if (endpoint === "/search/repositories") return includeRepo ? [githubRepo, githubRepo] : [];
      if (endpoint === "/search/users") return [];
      if (endpoint === "/search/code") return [];
      if (endpoint.includes("/repos") && !endpoint.includes("/commits")) return includeRepo ? [githubRepo] : [];
      return [];
    },
    async api(endpoint) {
      if (endpoint === "/users/alice") return { id: 7, login: "alice", html_url: "https://github.com/alice", email: "Alice@Example.com", created_at: collectedAt, updated_at: collectedAt };
      if (endpoint.includes("/git/trees/")) return { tree: [] };
      if (endpoint.startsWith("/repos/")) return githubRepo;
      return [];
    }
  };
}

function gitlabClient({ failSearch = false, includeProject = true } = {}) {
  return {
    authenticated: true,
    async list(endpoint) {
      if (failSearch && ["/projects", "/users", "/search"].includes(endpoint)) throw new Error("forbidden");
      if (endpoint === "/projects") return includeProject ? [gitlabProject, gitlabProject] : [];
      if (endpoint === "/users") return [];
      if (endpoint === "/search") return [];
      if (endpoint.includes("/projects") && endpoint.includes("/repository/")) return [];
      return [];
    },
    async api(endpoint) {
      if (endpoint === "/users") return [{ id: 8, username: "alice", web_url: "https://gitlab.com/alice" }];
      if (endpoint === "/users/8") return { id: 8, username: "alice", web_url: "https://gitlab.com/alice", public_email: "alice@example.com" };
      if (endpoint.startsWith("/projects/")) return gitlabProject;
      return [];
    }
  };
}

function gitlabEmailClient({ failUserSearch = false, failProjects = false, failContributors = false, failCommits = false, accountEmail = "alice@example.com", authorEmail = "alice@example.com", committerEmail = "bob@example.com" } = {}) {
  const calls = [];
  const client = {
    authenticated: true,
    calls,
    async list(endpoint, params = {}) {
      calls.push({ endpoint, params });
      if (endpoint === "/users") {
        if (failUserSearch) throw new Error("rate limited");
        const needle = String(params.public_email || params.search || "").trim().toLowerCase();
        if (needle.toLowerCase() !== String(accountEmail).toLowerCase()) return [];
        return [
          { id: 8, username: "alice", name: "Alice Dev", state: "active", public_email: authorEmail, web_url: "https://gitlab.com/alice" },
          { id: 8, username: "alice", name: "Alice Dev", state: "active", public_email: authorEmail, web_url: "https://gitlab.com/alice" }
        ];
      }
      if (endpoint === "/users/8/projects") {
        if (failProjects) throw new Error("forbidden");
        return [{ id: 2, name: "repo", path_with_namespace: "alice/repo", web_url: "https://gitlab.com/alice/repo", namespace: { full_path: "alice" }, visibility: "public", description: null, default_branch: "main", last_activity_at: collectedAt }];
      }
      if (endpoint === "/projects/2/repository/contributors") {
        if (failContributors) throw new Error("forbidden");
        return [{ id: 3, name: "Alice Dev", email: authorEmail, commits: 3, additions: 12, deletions: 2 }];
      }
      if (endpoint === "/projects/2/repository/commits") {
        if (failCommits) throw new Error("rate limited");
        return [{ id: "abc123", web_url: "https://gitlab.com/alice/repo/-/commit/abc123", title: "update", author_name: "Alice Dev", author_email: authorEmail, authored_date: collectedAt, committer_name: "Bob", committer_email: committerEmail, committed_date: collectedAt }];
      }
      return [];
    },
    async api() { return null; }
  };
  return client;
}

const otherRepo = { id: 2, name: "other", full_name: "owner/other", html_url: "https://github.com/owner/other", owner: { login: "owner" }, private: false, visibility: "public", description: null, homepage: null, created_at: collectedAt, updated_at: collectedAt, pushed_at: collectedAt, archived: false, fork: false, default_branch: "main" };

function commitItem(sha, authorEmail, committerEmail, repository = githubRepo, authorLogin = "alice", committerLogin = "alice") {
  return {
    sha, html_url: `${repository.html_url}/commit/${sha}`,
    commit: { message: `update ${sha}`, author: { name: "Alice Dev", email: authorEmail, date: collectedAt }, committer: { name: "Alice Dev", email: committerEmail, date: collectedAt } },
    author: { login: authorLogin }, committer: { login: committerLogin }, repository
  };
}

function emailClient({ failSearch = false, commitsByQuery = {} } = {}) {
  return {
    authenticated: true,
    async list(endpoint, params) {
      if (failSearch && endpoint.startsWith("/search/")) throw new Error("rate limited");
      if (endpoint !== "/search/commits") return [];
      return commitsByQuery[params.q] || [];
    },
    async api() { return null; }
  };
}

test("CLI parses domain investigations with and without keywords", () => {
  const parsed = parseCli(["domain", "Example.COM", "example", "--limit", "5", "--include-all", "--include-bots"], "github");
  assert.deepEqual(parsed.keywords, ["example"]);
  assert.equal(parsed.includeAll, true);
  assert.equal(parsed.includeBots, true);
  assert.deepEqual(parseCli(["domain", "example.com"], "gitlab").keywords, []);
});

test("CLI rejects malformed and traversal-like inputs", () => {
  assert.throws(() => parseCli(["domain", "../example.com"], "github"), /Invalid domain/);
  assert.throws(() => parseCli(["repository", "../secret"], "github"), /Invalid repository/);
  assert.throws(() => parseCli(["user", "a", "extra"], "github"), /does not accept keywords/);
  assert.throws(() => parseCli(["domain", "example.com", "--limit", "0"], "github"), /1 to 100/);
});

test("domain investigations distinguish keywords and deduplicate repositories", async () => {
  const report = await runGitHubInvestigation({ type: "domain", target: "example.com", keywords: ["brand"], limit: 5, client: githubClient(), collectedAt });
  assert.equal(report.repositories.length, 1);
  assert.deepEqual(report.query.keywords, ["brand"]);
  assert.ok(report.repositories[0].evidence.includes("exact_domain_repository_search"));
  assert.ok(report.repositories[0].evidence.includes("keyword_repository_search"));
});

test("weak keyword-only GitHub matches inspect matched files without recursive trees", async () => {
  let treeRequested = false;
  const client = {
    authenticated: true,
    async list(endpoint, params) {
      if (endpoint === "/search/code" && params.q.startsWith("brand")) return [{ path: "matched.html", html_url: `${githubRepo.html_url}/blob/main/matched.html`, repository: githubRepo }];
      return [];
    },
    async api(endpoint) {
      if (endpoint.includes("/git/trees/")) { treeRequested = true; throw new Error("tree should not be requested"); }
      if (endpoint.includes("/contents/matched.html")) return { encoding: "base64", content: Buffer.from("brand reference").toString("base64"), html_url: `${githubRepo.html_url}/blob/main/matched.html` };
      if (endpoint.startsWith("/repos/")) return githubRepo;
      return [];
    }
  };
  const report = await runGitHubInvestigation({ type: "domain", target: "example.com", keywords: ["brand"], limit: 5, client, collectedAt });
  assert.equal(treeRequested, false);
  assert.equal(report.repositories[0].relevance.scope, "keyword_only");
  assert.equal(report.partial, false);
});

test("user intelligence collects public profile email", async () => {
  const report = await runGitHubInvestigation({ type: "user", target: "alice", limit: 5, client: githubClient({ includeRepo: false }), collectedAt });
  assert.equal(report.users[0].username, "alice");
  assert.equal(report.emails[0].email, "alice@example.com");
});

test("GitLab user intelligence collects the exact public profile", async () => {
  const report = await runGitLabInvestigation({ type: "user", target: "alice", limit: 5, client: gitlabClient({ includeProject: false }), collectedAt });
  assert.equal(report.users[0].username, "alice");
  assert.equal(report.emails[0].email, "alice@example.com");
});

test("repository intelligence returns exact public repository", async () => {
  const report = await runGitHubInvestigation({ type: "repository", target: "owner/repo", limit: 5, client: githubClient(), collectedAt });
  assert.equal(report.repositories[0].full_name, "owner/repo");
  assert.deepEqual(report.repositories[0].evidence, ["exact_repository_lookup"]);
});

test("GitHub domain writer creates exactly the four primary files", () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "osint-test-"));
  try {
    const config = parseCli(["domain", "example.com"], "github");
    assert.equal(config.folder, "OUTPUT");
    const report = { platform: "github", query: { type: "domain", target: "example.com", keywords: [] }, collected_at: collectedAt, users: [], repositories: [], emails: [], domains: [], indicators: [], errors: [], partial: false };
    const directory = writeReport(report, path.join(temp, "custom"), new Date("2026-11-12T12:00:00Z"));
    assert.ok(directory.endsWith(path.join("custom", "12-11-2026", "github", "domains", "example.com")));
    assert.deepEqual(fs.readdirSync(directory).sort(), ["domain-intel.json", "repositories-intel.json", "results.json", "search.txt"]);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(directory, "repositories-intel.json"), "utf8")), report.repositories);
    assert.ok(outputDirectory(path.join(temp, config.folder), "github", "user", "alice").startsWith(temp));
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test("results.json defaults to evidence-backed 50-100 scores and includes provenance", () => {
  const report = {
    query: { target: "example.com", keywords: ["brand"] }, collected_at: collectedAt,
    repositories: [
      { full_name: "owner/exact", url: "https://github.com/owner/exact", evidence: ["exact_domain_homepage"], relevance: { score: 100, level: "strong", scope: "exact_domain" } },
      { full_name: "owner/moderate", url: "https://github.com/owner/moderate", evidence: ["exact_domain_repository_search", "keyword_repository_search"], relevance: { score: 50, level: "moderate", scope: "domain_search" } },
      { full_name: "owner/weak", url: "https://github.com/owner/weak", relevance: { score: 20, level: "weak", scope: "keyword_only" } }
    ],
    emails: [
      { email: "Person@Example.com", evidence: [
        { repository: "owner/exact", evidence_type: "public_commit_metadata" },
        { repository: "owner/exact", evidence_type: "public_commit_metadata" },
        { repository: "owner/exact", evidence_type: "public_file_content" },
        { repository: "owner/weak", evidence_type: "public_commit_metadata" }
      ] },
      { email: "moderate@example.com", evidence: [
        { repository: "owner/moderate", evidence_type: "public_commit_metadata", role: "author", sha: "abc123", source_url: "https://github.com/owner/moderate/commit/abc123", collected_at: collectedAt }
      ] },
      { email: "noreply@github.com", evidence: [{ repository: "owner/exact", evidence_type: "public_commit_metadata" }] },
      { email: "1+renovate[bot]@users.noreply.github.com", evidence: [{ repository: "owner/exact", evidence_type: "public_commit_metadata" }] }
    ]
  };
  const primary = buildPrimaryResults(report);
  assert.deepEqual(primary.totals, { repositories: 2, emails: 2, pairs: 2, intelligence: 1 });
  assert.ok(Array.isArray(primary.intelligence));
  assert.equal(primary.intelligence.length, 1);
  assert.equal(primary.intelligence[0].repository, "owner/weak");
  assert.equal(primary.intelligence[0].relevance_score, 20);
  assert.equal(primary.intelligence[0].relevance_level, "weak");
  assert.equal(primary.intelligence[0].scope, "keyword_only");
  assert.equal(primary.results[0].email, "person@example.com");
  assert.equal(primary.results[0].amount, 2);
  assert.equal(primary.results[1].relevance_score, 50);
  assert.equal(primary.results[1].relevance_level, "moderate");
  assert.equal(primary.results[1].scope, "domain_search");
  assert.deepEqual(primary.results[1].repository_evidence, ["exact_domain_repository_search", "keyword_repository_search"]);
  assert.deepEqual(primary.results[1].commit_evidence, [{ role: "author", sha: "abc123", source_url: "https://github.com/owner/moderate/commit/abc123", collected_at: collectedAt }]);
  assert.equal(buildPrimaryResults(report, { includeAll: true }).results.length, 3);
  assert.equal(buildPrimaryResults(report, { includeBots: true }).results.length, 4);
});

test("result pairs carry a confidence score derived from evidence quality", () => {
  const report = {
    query: { target: "example.com", keywords: ["brand"] }, collected_at: collectedAt,
    repositories: [
      { full_name: "owner/exact", url: "https://github.com/owner/exact", evidence: ["exact_domain_homepage"], relevance: { score: 100, level: "strong", scope: "exact_domain" }, stargazers_count: 340, size: 1024, created_at: collectedAt },
      { full_name: "owner/contextual", url: "https://github.com/owner/contextual", evidence: ["exact_domain_code_match", "keyword_code_match"], relevance: { score: 40, level: "moderate", scope: "domain_search" }, stargazers_count: 12, size: 456, created_at: collectedAt },
      { full_name: "owner/weak", url: "https://github.com/owner/weak", relevance: { score: 10, level: "weak", scope: "keyword_only" } }
    ],
    emails: [
      { email: "person@example.com", evidence: [{ repository: "owner/exact", evidence_type: "public_commit_metadata" }] },
      { email: "listing@example.com", evidence: [{ repository: "owner/contextual", evidence_type: "public_commit_metadata" }] }
    ]
  };
  const primary = buildPrimaryResults(report, { includeAll: true });
  const contextual = primary.results.find(row => row.repository === "owner/contextual");
  assert.equal(contextual.relevance_score, 40);
  assert.equal(contextual.confidence_score, 40);
  assert.equal(contextual.confidence_level, "moderate");
  assert.equal(contextual.repository_size, 456);
  assert.equal(contextual.repository_stargazers, 12);
  assert.equal(contextual.repository_created_at, collectedAt);
  assert.equal(contextual.repository_owner, null);
  assert.equal(contextual.repository_owner_email, null);
  assert.equal(contextual.repository_branch_count, null);
  assert.ok(Array.isArray(contextual.repository_commiters));
  const exact = primary.results.find(row => row.repository === "owner/exact");
  assert.equal(exact.confidence_score, 100);
  assert.equal(exact.confidence_level, "strong");
  assert.equal(exact.repository_size, 1024);
  assert.equal(exact.repository_stargazers, 340);
  assert.equal(exact.repository_created_at, collectedAt);
  assert.equal(exact.repository_owner, null);
  assert.equal(exact.repository_owner_email, null);
  assert.equal(exact.repository_branch_count, null);
  assert.ok(Array.isArray(exact.repository_commiters));
});

test("GitHub contextual code matches score low for large repositories", async () => {
  const contextualClient = {
    authenticated: true,
    async list(endpoint, params) {
      if (endpoint === "/search/repositories") return [];
      if (endpoint === "/search/users") return [];
      if (endpoint === "/search/code") return params.q === `"example.com" in:file` ? [{ path: "index.html", html_url: "https://github.com/thirdparty/AT/blob/main/index.html", repository: { ...githubRepo, full_name: "thirdparty/AT", name: "AT", size: 30000 } }] : [];
      return [];
    },
    async api(endpoint) {
      if (endpoint.includes("/git/trees/")) return { tree: [] };
      if (endpoint.includes("/contents/")) return { encoding: "base64", content: Buffer.from("example.com login form action").toString("base64"), html_url: "https://github.com/thirdparty/AT/blob/main/index.html" };
      if (endpoint.includes("/repos") && !endpoint.includes("/commits")) return { ...githubRepo, full_name: "thirdparty/AT", size: 30000 };
      return [];
    }
  };
  const report = await runGitHubInvestigation({ type: "domain", target: "example.com", keywords: ["brand"], limit: 5, client: contextualClient, collectedAt });
  assert.equal(report.repositories.length, 1);
  assert.equal(report.repositories[0].full_name, "thirdparty/AT");
  assert.equal(report.repositories[0].relevance.score, 32);
  assert.equal(report.repositories[0].relevance.level, "weak");
  assert.equal(report.repositories[0].relevance.scope, "domain_search");
  assert.equal(report.repositories[0].relevance.deployment_context, false);
});

test("GitHub deployment-context code matches score by repository size", async () => {
  const contextualClient = {
    authenticated: true,
    async list(endpoint, params) {
      if (endpoint === "/search/repositories") return [];
      if (endpoint === "/search/users") return [];
      if (endpoint === "/search/code") return params.q === `"example.com" in:file` ? [{ path: "index.html", html_url: "https://github.com/brand/brand-site/blob/main/index.html", repository: { ...githubRepo, full_name: "brand/brand-site", name: "brand-site", size: 753 } }] : [];
      return [];
    },
    async api(endpoint) {
      if (endpoint.includes("/git/trees/")) return { tree: [] };
      if (endpoint.includes("/contents/")) return { encoding: "base64", content: Buffer.from("example.com login form action").toString("base64"), html_url: "https://github.com/brand/brand-site/blob/main/index.html" };
      if (endpoint.includes("/repos") && !endpoint.includes("/commits")) return { ...githubRepo, full_name: "brand/brand-site", size: 753 };
      return [];
    }
  };
  const report = await runGitHubInvestigation({ type: "domain", target: "example.com", keywords: ["brand"], limit: 5, client: contextualClient, collectedAt });
  assert.equal(report.repositories.length, 1);
  assert.equal(report.repositories[0].relevance.score, 64);
  assert.equal(report.repositories[0].relevance.level, "moderate");
  assert.equal(report.repositories[0].relevance.scope, "exact_domain");
});

test("GitHub Pages owner repositories are added as exact domain candidates", async () => {
  const pagesClient = {
    authenticated: true,
    async list(endpoint, params) {
      if (endpoint === "/search/repositories") return [];
      if (endpoint === "/search/users") return [];
      if (endpoint === "/search/code") return [];
      if (endpoint === "/users/notelopierdas1924-lang/repos") return [{ full_name: "notelopierdas1924-lang/notelopierdas1924-lang.github.io", name: "notelopierdas1924-lang.github.io", owner: { login: "notelopierdas1924-lang" }, html_url: "https://github.com/notelopierdas1924-lang/notelopierdas1924-lang.github.io", homepage: "https://notelopierdas1924-lang.github.io", description: null, visibility: "public", archived: false, fork: false, default_branch: "main", stargazers_count: 0, size: 300, created_at: collectedAt, updated_at: collectedAt, pushed_at: collectedAt }];
      return [];
    },
    async api(endpoint) {
      if (endpoint.includes("/git/trees/")) return { tree: [] };
      if (endpoint.includes("/contents/")) return { encoding: "base64", content: Buffer.from("<title>Solicita tu credito</title>").toString("base64"), html_url: "https://github.com/notelopierdas1924-lang/notelopierdas1924-lang.github.io/blob/main/index.html" };
      if (endpoint.includes("/repos") && !endpoint.includes("/commits") && !endpoint.includes("/branches")) return { full_name: "notelopierdas1924-lang/notelopierdas1924-lang.github.io", name: "notelopierdas1924-lang.github.io", owner: { login: "notelopierdas1924-lang" }, html_url: "https://github.com/notelopierdas1924-lang/notelopierdas1924-lang.github.io", homepage: "https://notelopierdas1924-lang.github.io", description: null, visibility: "public", archived: false, fork: false, default_branch: "main", stargazers_count: 0, size: 300, created_at: collectedAt, updated_at: collectedAt, pushed_at: collectedAt };
      if (endpoint.startsWith("/users/")) return { login: "notelopierdas1924-lang", id: 9, html_url: "https://github.com/notelopierdas1924-lang" };
      return [];
    }
  };
  const report = await runGitHubInvestigation({ type: "domain", target: "notelopierdas1924-lang.github.io", keywords: ["Solicita tu credito"], limit: 5, client: pagesClient, collectedAt });
  assert.equal(report.repositories.length, 1);
  assert.equal(report.repositories[0].full_name, "notelopierdas1924-lang/notelopierdas1924-lang.github.io");
  assert.ok(report.repositories[0].evidence.includes("exact_domain_homepage"));
  assert.equal(report.repositories[0].relevance.score, 100);
  assert.equal(report.repositories[0].relevance.level, "strong");
});

test("GitHub Pages owner profile and canonical repository survive a failing repository listing", async () => {
  const owner = "example-pages-owner";
  const repo = {
    full_name: `${owner}/${owner}.github.io`, name: `${owner}.github.io`, owner: { login: owner },
    html_url: `https://github.com/${owner}/${owner}.github.io`, homepage: null, private: false,
    visibility: "public", description: null, archived: false, fork: false, default_branch: "main",
    stargazers_count: 0, size: 300, created_at: collectedAt, updated_at: collectedAt, pushed_at: collectedAt
  };
  const client = {
    authenticated: true,
    async list(endpoint) {
      if (endpoint === `/users/${owner}/repos`) throw new Error("fetch failed");
      return [];
    },
    async api(endpoint) {
      if (endpoint === `/users/${owner}`) return { id: 1, login: owner, html_url: `https://github.com/${owner}`, email: "owner@example.com", name: "Owner", bio: "Public bio", blog: "https://example.com" };
      if (endpoint === `/repos/${owner}/${owner}.github.io`) return repo;
      if (endpoint.includes("/git/trees/")) return { tree: [] };
      if (endpoint.startsWith("/repos/")) return repo;
      return null;
    }
  };
  const report = await runGitHubInvestigation({ type: "domain", target: `${owner}.github.io`, limit: 5, client, collectedAt });
  assert.equal(report.repositories.length, 1);
  assert.equal(report.repositories[0].full_name, `${owner}/${owner}.github.io`);
  assert.ok(report.repositories[0].evidence.includes("github_pages_canonical_repository"));
  assert.equal(report.repositories[0].relevance.score, 100);
  assert.equal(report.repositories[0].relevance.scope, "exact_domain");
  assert.equal(report.repositories[0].owner_profile.public_email, "owner@example.com");
  assert.equal(report.users[0].username, owner);
  assert.equal(report.users[0].public_email, "owner@example.com");
});

test("email and canonical repository deduplication is deterministic", () => {
  assert.deepEqual(dedupeEmails(["A@Example.com", "a@example.com"]), ["a@example.com"]);
  assert.equal(dedupeRepositories([{ url: "https://x.test/A/" }, { url: "https://x.test/a" }]).length, 1);
});

test("observable extraction excludes common filenames and JavaScript properties", () => {
  const result = extractObservables("1.jpg array.from auth-v2-login.html example.com https://safe.example/path");
  assert.deepEqual(result.domains, ["example.com", "safe.example"]);
});

test("observable extraction filters JavaScript identifiers and package names", () => {
  const result = extractObservables("const config = { ... } c.req.url entry.count pool.sort acorn-8.19.0.tgz sharp-0.35.2.tgz evil-domain.com safe.example https://good.example/path");
  assert.deepEqual(result.domains, ["evil-domain.com", "good.example", "safe.example"]);
});

test("repository size scaling inverts so very large repositories score lower", () => {
  assert.equal(sizeFactor(0), 1);
  assert.equal(sizeFactor(753), 0.8);
  assert.equal(sizeFactor(1024), 0.8);
  assert.equal(sizeFactor(10240), 0.6);
  assert.equal(sizeFactor(30000), 0.4);
});

test("bulk data paths are detected for exact domain validation", () => {
  assert.equal(isBulkDataPath("web/db/sid/6021280.json"), true);
  assert.equal(isBulkDataPath("index.html"), false);
  assert.equal(isBulkDataPath("src/routes/que-es-estudio-de-credito[.]html.tsx"), false);
});

test("requester retries rate limits and surfaces 404 without retry", async () => {
  let calls = 0;
  const request = createRequester({
    fetchImpl: async () => {
      calls += 1;
      return calls === 1
        ? new Response("limited", { status: 429, headers: { "retry-after": "1" } })
        : new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } });
    }, sleepImpl: async () => {}, retries: 2
  });
  assert.deepEqual(await request("https://api.github.com/test"), { ok: true });
  assert.equal(calls, 2);
  const missing = createRequester({ fetchImpl: async () => new Response("missing", { status: 404 }), retries: 2 });
  await assert.rejects(() => missing("https://api.github.com/missing"), error => error instanceof ApiError && error.status === 404);
});

test("requester retries transient network failures", async () => {
  let calls = 0;
  const request = createRequester({
    fetchImpl: async () => {
      calls += 1;
      if (calls < 3) {
        const error = new TypeError("fetch failed");
        error.cause = { code: "ECONNRESET" };
        throw error;
      }
      return new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } });
    }, sleepImpl: async () => {}, retries: 2
  });
  assert.deepEqual(await request("https://api.github.com/test"), { ok: true });
  assert.equal(calls, 3);
});

test("empty results and search failures are represented without fabricated data", async () => {
  const empty = await runGitHubInvestigation({ type: "domain", target: "example.com", limit: 2, client: githubClient({ includeRepo: false }), collectedAt });
  assert.deepEqual(empty.repositories, []);
  const partial = await runGitHubInvestigation({ type: "domain", target: "example.com", limit: 2, client: githubClient({ failSearch: true }), collectedAt });
  assert.equal(partial.partial, true);
  assert.ok(partial.errors.length > 0);
});

test("GitHub and GitLab reports share the intelligence envelope", async () => {
  const github = await runGitHubInvestigation({ type: "domain", target: "example.com", limit: 2, client: githubClient({ includeRepo: false }), collectedAt });
  const gitlab = await runGitLabInvestigation({ type: "domain", target: "example.com", limit: 2, client: gitlabClient({ includeProject: false }), collectedAt });
  const keys = ["platform", "query", "collected_at", "capabilities", "users", "repositories", "emails", "domains", "indicators", "errors", "partial"];
  assert.deepEqual(Object.keys(github), keys);
  assert.deepEqual(Object.keys(gitlab), keys);
});

test("static inspection classifies evidence conservatively", () => {
  const indicators = inspectContent('<form action="https://forms.example/collect"><input type="password"></form>', { sourceUrl: "https://github.com/o/r/blob/main/index.html", repository: "o/r", path: "index.html" }, collectedAt);
  assert.equal(indicators[0].severity, "medium");
  assert.match(indicators[0].reason, /manual review/);
  assert.equal(indicators[0].source_url, "https://github.com/o/r/blob/main/index.html");
});

test("CLI accepts email investigations with validated targets", () => {
  const parsed = parseCli(["email", "alice@example.com", "--limit", "10", "--json"], "github");
  assert.equal(parsed.type, "email");
  assert.equal(parsed.target, "alice@example.com");
  assert.equal(parsed.json, true);
  assert.equal(parsed.limit, 10);
});

test("CLI rejects invalid email investigations and keywords", () => {
  assert.throws(() => parseCli(["email", "not-an-email"], "github"), /Invalid email/);
  assert.throws(() => parseCli(["email", "alice@example.com", "brand"], "github"), /does not accept keywords/);
  assert.throws(() => parseCli(["user", "alice", "--include-bots"], "github"), /supported only for GitHub domain and email/);
});

test("email investigations search author and committer commit emails and collect repositories", async () => {
  const queries = [];
  const client = {
    authenticated: true,
    async list(endpoint, params) {
      if (endpoint === "/search/commits") { queries.push(params.q); return params.q === "author-email:alice@example.com" ? [commitItem("abc123", "alice@example.com", "bob@example.com", otherRepo, "alice", "bob")] : []; }
      return [];
    },
    async api() { return null; }
  };
  const report = await runGitHubInvestigation({ type: "email", target: "Alice@Example.com", limit: 5, client, collectedAt });
  assert.deepEqual(queries, ["author-email:alice@example.com", "committer-email:alice@example.com"]);
  assert.equal(report.repositories.length, 1);
  assert.equal(report.repositories[0].full_name, "owner/other");
  assert.deepEqual(report.repositories[0].evidence, ["email_commit_search"]);
  assert.equal(report.repositories[0].relevance.score, 100);
  assert.equal(report.repositories[0].relevance.level, "strong");
  assert.equal(report.repositories[0].relevance.scope, "email_commit");
  assert.equal(report.repositories[0].commits.length, 1);
  assert.equal(report.repositories[0].commits[0].sha, "abc123");
  assert.equal(report.repositories[0].commits[0].author.email, "alice@example.com");
  assert.equal(report.emails.length, 1);
  assert.equal(report.emails[0].email, "alice@example.com");
  assert.deepEqual(report.emails[0].repositories, ["owner/other"]);
  assert.equal(report.emails[0].evidence.length, 1);
  assert.equal(report.emails[0].evidence[0].role, "author");
  assert.equal(report.emails[0].evidence[0].sha, "abc123");
  assert.equal(report.users.length, 1);
  assert.equal(report.users[0].username, "alice");
});

test("email investigations deduplicate commits by repository and sha", async () => {
  const commit = commitItem("abc123", "alice@example.com", "alice@example.com", otherRepo);
  const report = await runGitHubInvestigation({ type: "email", target: "alice@example.com", limit: 5, client: emailClient({ commitsByQuery: { "author-email:alice@example.com": [commit], "committer-email:alice@example.com": [commit] } }), collectedAt });
  assert.equal(report.repositories.length, 1);
  assert.equal(report.repositories[0].commits.length, 1);
  assert.equal(report.emails.length, 1);
  assert.equal(report.emails[0].evidence.length, 2);
  assert.ok(report.emails[0].evidence.some(item => item.role === "author"));
  assert.ok(report.emails[0].evidence.some(item => item.role === "committer"));
});

test("email investigations handle empty results and API failures without fabricated data", async () => {
  const empty = await runGitHubInvestigation({ type: "email", target: "nobody@example.com", limit: 5, client: emailClient({ includeCommit: false }), collectedAt });
  assert.deepEqual(empty.repositories, []);
  assert.deepEqual(empty.emails, []);
  assert.equal(empty.partial, false);
  const partial = await runGitHubInvestigation({ type: "email", target: "alice@example.com", limit: 5, client: emailClient({ failSearch: true }), collectedAt });
  assert.equal(partial.partial, true);
  assert.ok(partial.errors.length > 0);
});

test("GitHub email writer creates the email report files", () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "osint-test-"));
  try {
    const report = { platform: "github", query: { type: "email", target: "alice@example.com", keywords: [] }, collected_at: collectedAt, users: [], repositories: [], emails: [], domains: [], indicators: [], errors: [], partial: false };
    const directory = writeReport(report, path.join(temp, "custom"), new Date("2026-11-12T12:00:00Z"));
    assert.match(directory, /custom\\12-11-2026\\github\\emails\\alice_.*/);
    assert.deepEqual(fs.readdirSync(directory).sort(), ["email-intel.json", "repositories-intel.json"]);
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test("GitLab usage and CLI accept email investigations with validated targets", () => {
  assert.ok(usage("gitlab").includes("email <email>"));
  const parsed = parseCli(["email", "alice@example.com", "--limit", "10", "--json"], "gitlab");
  assert.equal(parsed.type, "email");
  assert.equal(parsed.target, "alice@example.com");
  assert.equal(parsed.json, true);
  assert.equal(parsed.limit, 10);
});

test("GitLab email investigations discover public accounts and validate author commit evidence", async () => {
  const client = gitlabEmailClient({ accountEmail: "alice@example.com", authorEmail: "alice@example.com", committerEmail: "bob@example.com" });
  const report = await runGitLabInvestigation({ type: "email", target: "alice@example.com", limit: 5, client, collectedAt });
  assert.equal(report.users.length, 1);
  assert.equal(report.users[0].username, "alice");
  assert.equal(report.users[0].evidence, "public_email_match");
  assert.equal(report.emails.length, 1);
  assert.equal(report.emails[0].email, "alice@example.com");
  const evidenceTypes = report.emails[0].evidence.map(item => item.evidence_type);
  assert.ok(evidenceTypes.includes("public_email_match"));
  assert.ok(evidenceTypes.includes("author_email_match"));
  assert.equal(report.emails[0].evidence.filter(item => item.evidence_type === "author_email_match").length, 1);
  assert.equal(report.repositories.length, 1);
  assert.equal(report.repositories[0].full_name, "alice/repo");
  assert.equal(report.repositories[0].id, 2);
  assert.equal(report.repositories[0].visibility, "public");
  assert.equal(report.repositories[0].commits.length, 1);
  assert.equal(report.repositories[0].commits[0].sha, "abc123");
  assert.equal(report.repositories[0].commits[0].author.email, "alice@example.com");
  assert.equal(report.repositories[0].evidence.includes("account_project_association"), true);
  assert.equal(report.repositories[0].relevance.score, 100);
});

test("GitLab email investigations match committers, deduplicate commits and merge evidence", async () => {
  const client = gitlabEmailClient({ accountEmail: "alice@example.com", authorEmail: "alice@example.com", committerEmail: "alice@example.com" });
  const report = await runGitLabInvestigation({ type: "email", target: "Alice@Example.com", limit: 5, client, collectedAt });
  assert.equal(report.repositories.length, 1);
  assert.equal(report.repositories[0].commits.length, 1);
  assert.deepEqual(report.repositories[0].commits.map(commit => commit.sha), ["abc123"]);
  const evidenceTypes = report.emails[0].evidence.map(item => item.evidence_type);
  assert.ok(evidenceTypes.includes("author_email_match"));
  assert.ok(evidenceTypes.includes("committer_email_match"));
  assert.ok(evidenceTypes.includes("contributor_email_match"));
  assert.equal(report.emails[0].evidence.filter(item => item.evidence_type === "author_email_match").length, 1);
  assert.equal(report.emails[0].evidence.filter(item => item.evidence_type === "committer_email_match").length, 1);
});

test("GitLab email investigations handle empty results and API failures without fabricated data", async () => {
  const empty = await runGitLabInvestigation({ type: "email", target: "nobody@example.com", limit: 5, client: gitlabEmailClient({ accountEmail: "unknown@example.com" }), collectedAt });
  assert.deepEqual(empty.repositories, []);
  assert.deepEqual(empty.emails, []);
  assert.equal(empty.partial, false);
  assert.ok(empty.errors.some(error => error.includes("public email account discovery")));
  const partial = await runGitLabInvestigation({ type: "email", target: "alice@example.com", limit: 5, client: gitlabEmailClient({ failUserSearch: true }), collectedAt });
  assert.equal(partial.partial, true);
  assert.ok(partial.errors.length > 0);
});

test("GitLab email investigations fall back to the email local part for account discovery", async () => {
  const client = gitlabEmailClient({ accountEmail: "example.user" });
  const report = await runGitLabInvestigation({ type: "email", target: "example.user@example.org", limit: 5, client, collectedAt });
  assert.equal(report.users.length, 1);
  assert.equal(report.users[0].username, "alice");
  assert.equal(report.repositories.length, 1);
  assert.equal(report.repositories[0].full_name, "alice/repo");
  assert.equal(report.errors.length, 0);
});

test("GitLab email writer creates the email report files", () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "osint-test-"));
  try {
    const report = { platform: "gitlab", query: { type: "email", target: "alice@example.com", keywords: [] }, collected_at: collectedAt, users: [], repositories: [], emails: [], domains: [], indicators: [], errors: [], partial: false };
    const directory = writeReport(report, path.join(temp, "custom"), new Date("2026-11-12T12:00:00Z"));
    assert.match(directory, /gitlab[\\/]emails[\\/]alice_/);
    assert.deepEqual(fs.readdirSync(directory).sort(), ["email-intel.json", "repositories-intel.json"]);
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});
