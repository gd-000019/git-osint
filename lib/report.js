"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { atomicWrite, outputDirectory } = require("./common");

function summaryText(report) {
  const lines = [
    `${report.platform.toUpperCase()} PUBLIC OSINT REPORT`, "=".repeat(68),
    `Collected: ${report.collected_at}`, `Type: ${report.query.type}`, `Target: ${report.query.target}`,
    `Keywords: ${report.query.keywords.join(", ") || "N/A"}`, `Repositories: ${report.repositories.length}`,
    `Users: ${report.users.length}`, `Emails: ${report.emails.length}`, `Indicators: ${report.indicators.length}`,
    `Partial: ${report.partial}`, "", "Repository relevance is evidence, not proof of ownership or malicious intent.", "",
    "REPOSITORIES", "=".repeat(68)
  ];
  for (const repo of report.repositories) lines.push(
    `Repository: ${repo.full_name || repo.name || "N/A"}`, `URL: ${repo.url || "N/A"}`,
    `Relevance: ${repo.relevance ? `${repo.relevance.score}/100 (${repo.relevance.level}, ${repo.relevance.scope})` : "N/A"}`,
    `Description: ${repo.description || "N/A"}`, `Visibility: ${repo.visibility || "N/A"}`,
    `Updated: ${repo.updated_at || "N/A"}`, `Evidence: ${(repo.evidence || []).join("; ") || "N/A"}`, ""
  );
  lines.push("USERS", "=".repeat(68));
  for (const user of report.users) lines.push(`${user.username || "N/A"} | ${user.url || "N/A"} | ${user.evidence || "N/A"}`);
  lines.push("", "INDICATORS", "=".repeat(68));
  for (const item of report.indicators) lines.push(`${item.severity} | ${item.type} | ${item.repository || "N/A"} | ${item.source_url}`, `  ${item.reason}`);
  lines.push("", "ERRORS", "=".repeat(68), ...report.errors);
  return `${lines.join("\n")}\n`;
}

function emailText(report) {
  const lines = ["UNIQUE PUBLIC EMAILS", "=".repeat(68), "Commit identities are user-configured and do not prove account ownership.", ""];
  for (const item of report.emails) lines.push(item.email, `  Repositories: ${(item.repositories || []).join(", ") || "N/A"}`, `  Evidence: ${(item.evidence || []).length}`, "");
  return `${lines.join("\n")}\n`;
}

function pairConfidence(repository, evidence = []) {
  const score = Number(repository?.relevance?.score) || 0;
  const types = new Set([...(repository?.evidence || []), ...evidence.map(item => item?.evidence_type).filter(Boolean)]);
  const hasExactDomain = [...types].some(type => String(type).startsWith("exact_domain") || type === "github_pages_owner" || type === "github_pages_canonical_repository");
  const confidence = hasExactDomain ? score : Math.min(score, 30);
  const confidenceScore = Math.min(100, Math.max(0, Math.round(confidence)));
  return { confidence_score: confidenceScore, confidence_level: confidenceScore >= 80 ? "strong" : confidenceScore >= 40 ? "moderate" : "weak" };
}

function committerSummaries(repository, commitEvidence = []) {
  const sourceBySha = new Map(commitEvidence.map(item => [String(item.sha || ""), item.source_url]).filter(([sha]) => sha));
  const latestByEmail = new Map();
  for (const commit of repository?.commits || []) {
    for (const [role, identity] of [["author", commit.author], ["committer", commit.committer]]) {
      if (!identity?.email) continue;
      const date = identity.date || null;
      const existing = latestByEmail.get(identity.email);
      if (existing && new Date(existing.commit_date || 0) >= new Date(date || 0)) continue;
      latestByEmail.set(identity.email, {
        commit_email: identity.email,
        commit_file: sourceBySha.get(String(commit.sha || "")) || commit.url || repository?.full_name,
        commit_date: date
      });
    }
  }
  return [...latestByEmail.values()].sort((a, b) => String(a.commit_email).localeCompare(String(b.commit_email)));
}

const COMMIT_EVIDENCE_TYPES = new Set(["public_commit_metadata", "author_email_match", "committer_email_match"]);

function buildPrimaryResults(report, { includeAll = false, includeBots = false } = {}) {
  const repositories = new Map();
  for (const repository of report.repositories || []) {
    if (!repository.full_name || !repository.relevance) continue;
    const score = Number(repository.relevance.score) || 0;
    if (!includeAll && score < 50) continue;
    repositories.set(repository.full_name, repository);
  }

  const pairs = new Map();
  for (const entry of report.emails || []) {
    const email = String(entry.email || "").trim().toLowerCase();
    if (!email || (!includeBots && email.includes("noreply"))) continue;
    for (const evidence of entry.evidence || []) {
      if (!COMMIT_EVIDENCE_TYPES.has(evidence.evidence_type)) continue;
      const repository = repositories.get(evidence.repository);
      if (!repository) continue;
      const key = `${repository.full_name}\0${email}`;
      if (!pairs.has(key)) {
        const confidence = pairConfidence(repository, entry.evidence || []);
        pairs.set(key, {
          repository: repository.full_name,
          repository_url: repository.url,
          relevance_score: Number.isInteger(repository.relevance.score) ? repository.relevance.score : 0,
          relevance_level: repository.relevance.level,
          scope: repository.relevance.scope,
          repository_evidence: [...new Set(repository.evidence || [])].sort(),
          email,
          amount: 0,
          commit_evidence: [],
          repository_size: repository.size ?? null,
          repository_stargazers: repository.stargazers_count ?? null,
          repository_created_at: repository.created_at ?? null,
          repository_owner: repository.owner ?? null,
          repository_owner_email: repository.owner_email ?? null,
          repository_owner_profile: repository.owner_profile ?? null,
          repository_branch_count: repository.branch_count ?? null,
          confidence_score: confidence.confidence_score,
          confidence_level: confidence.confidence_level
        });
      }
      const pair = pairs.get(key);
      pair.amount += 1;
      pair.commit_evidence.push({
        role: evidence.role || null,
        sha: evidence.sha || null,
        source_url: evidence.source_url || null,
        collected_at: evidence.collected_at || null
      });
    }
  }

  for (const pair of pairs.values()) {
    pair.commit_evidence = [...new Map(pair.commit_evidence.map(item => [
      `${item.role}|${item.sha}|${item.source_url}`,
      item
    ])).values()].sort((a, b) =>
      String(a.source_url).localeCompare(String(b.source_url)) ||
      String(a.role).localeCompare(String(b.role))
    );
    pair.repository_commiters = committerSummaries(repositories.get(pair.repository), pair.commit_evidence);
  }

  const results = [...pairs.values()].sort((a, b) =>
    b.relevance_score - a.relevance_score ||
    b.amount - a.amount ||
    a.repository.localeCompare(b.repository) ||
    a.email.localeCompare(b.email)
  );

  const intelligence = (report.repositories || [])
    .filter(repo => repo.relevance && !results.some(row => row.repository === repo.full_name))
    .sort((a, b) => (Number(b.relevance.score) || 0) - (Number(a.relevance.score) || 0))
    .slice(0, 10)
    .map(repo => ({
      repository: repo.full_name,
      repository_url: repo.url,
      relevance_score: Number(repo.relevance.score) || 0,
      relevance_level: repo.relevance.level,
      scope: repo.relevance.scope,
      evidence: [...new Set(repo.evidence || [])],
      stargazers: repo.stargazers_count ?? null
    }));

  return {
    search_domain: report.query.target,
    search_keyword: report.query.keywords[0] || "",
    generated_at: report.collected_at,
    totals: {
      repositories: new Set(results.map(row => row.repository)).size,
      emails: new Set(results.map(row => row.email)).size,
      pairs: results.length,
      intelligence: intelligence.length
    },
    intelligence,
    results
  };
}

function writeReport(report, root, now = new Date(), options = {}) {
  const directory = outputDirectory(root, report.platform, report.query.type, report.query.target, now);
  const json = `${JSON.stringify(report, null, 2)}\n`;
  const type = report.query.type;
  const files = new Map();
  if (report.platform === "github") {
    if (type === "domain") {
      files.set("domain-intel.json", json);
      files.set("repositories-intel.json", `${JSON.stringify(report.repositories, null, 2)}\n`);
      files.set("search.txt", summaryText(report));
      files.set("results.json", `${JSON.stringify(buildPrimaryResults(report, options), null, 2)}\n`);
    } else if (type === "user") {
      files.set("user-intel.json", json);
      files.set("user-intel.txt", summaryText(report));
      files.set("unique-emails.txt", emailText(report));
    } else if (type === "email") {
      files.set("email-intel.json", json);
      files.set("repositories-intel.json", `${JSON.stringify(report.repositories, null, 2)}\n`);
    } else files.set("repository-intel.json", json);
  } else {
    if (type === "domain") {
      files.set("gitlab-intel.json", json);
      files.set("gitlab-search.txt", summaryText(report));
      files.set("gitlab-emails.txt", emailText(report));
    } else if (type === "user") {
      files.set("user-intel.json", json);
      files.set("unique-emails.txt", emailText(report));
    } else if (type === "email") {
      files.set("email-intel.json", json);
      files.set("repositories-intel.json", `${JSON.stringify(report.repositories, null, 2)}\n`);
    } else files.set("repository-intel.json", json);
  }
  if (report.platform === "github" && type === "domain") {
    fs.rmSync(path.join(directory, "runs"), { recursive: true, force: true });
    for (const legacy of ["repositories.json", "unique-emails.txt"]) fs.rmSync(path.join(directory, legacy), { force: true });
  }
  for (const [name, content] of files) {
    atomicWrite(path.join(directory, name), content);
  }
  return directory;
}

module.exports = { summaryText, emailText, buildPrimaryResults, writeReport, committerSummaries };
