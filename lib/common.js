"use strict";

const fs = require("node:fs");
const path = require("node:path");
const net = require("node:net");

const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b/gi;
const URL_RE = /https?:\/\/[^\s<>"'`{}|\\^\[\]]+/gi;
const HOST_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/gi;
const IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const HOST_PATTERN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const STRONG_THRESHOLD = 80;
const MODERATE_THRESHOLD = 40;
const SIZE_TIERS = [ { max: 256, factor: 1 }, { max: 1024, factor: 0.8 }, { max: 10240, factor: 0.6 }, { max: Infinity, factor: 0.4 } ];

function sizeFactor(sizeKb) {
  const size = Number(sizeKb) || 0;
  for (const tier of SIZE_TIERS) { if (size <= tier.max) return tier.factor; }
  return SIZE_TIERS[SIZE_TIERS.length - 1].factor;
}

function isBulkDataPath(path) {
  const clean = String(path || "");
  const segments = clean.split("/").filter(Boolean);
  const fileName = segments.at(-1) || "";
  if (/\.(json|sql|db|csv|xml|ya?ml|ndjson|parquet|avro|orc)$/i.test(fileName)) return true;
  const bulkMarkers = ["db", "database", "datastore", "data", "dump", "backup", "migration", "seed", "fixture", "blob", "queue"];
  if (segments.some(segment => bulkMarkers.includes(segment.toLowerCase()))) return true;
  if (segments.length > 3) return true;
  return false;
}

const GITHUB_RELEVANCE_WEIGHTS = { exact_domain_homepage: 100, exact_domain_code_match: 80, exact_domain_repository_search: 40, keyword_code_match: 20, keyword_repository_search: 10, exact_repository_lookup: 100, public_user_repository: 100, github_pages_owner: 60, github_pages_canonical_repository: 100, email_commit_search: 100 };
const GITLAB_RELEVANCE_WEIGHTS = { exact_domain_homepage: 100, exact_domain_code_match: 80, exact_domain_project_search: 40, keyword_code_match: 20, keyword_project_search: 10, exact_repository_lookup: 100, public_user_repository: 100, public_email_match: 100, account_project_association: 100, contributor_email_match: 100, author_email_match: 100, committer_email_match: 100 };
const FILE_EXTENSIONS = new Set(["avif", "bmp", "csv", "gif", "htm", "html", "ico", "jpeg", "jpg", "js", "json", "map", "md", "pdf", "php", "png", "svg", "txt", "webp", "woff", "woff2", "xml", "tgz", "tar", "gz", "mjs", "cjs", "mts", "cts", "ts", "tsx", "jsx", "yml", "yaml", "lock", "conf", "cfg", "ini", "properties", "sh", "bash", "zsh"]);
const LOW_VALUE_HOST_TLDS = new Set(["url", "type", "key", "status", "user", "res", "req", "env", "ev", "meta", "data", "count", "length", "sort", "filter", "map", "index", "item", "value", "field", "stage", "state", "props", "values", "keys", "includes", "entries", "from", "assign", "prototype", "replace", "callback", "handler", "settings", "options", "context", "target", "source", "result", "error", "err", "ok", "ids", "uuid", "date", "time", "temp", "path", "dir", "dirs", "name", "names", "title", "body", "text", "head", "tail", "next", "prev", "alt", "ref", "refs", "self", "ctx", "reqs", "resps", "params", "token", "host", "hosts", "server", "client", "request", "response", "header", "headers", "cookie", "cookies", "storage", "document", "window", "navigator", "location", "history", "element", "elements", "node", "nodes", "child", "children", "parent", "parents", "sibling", "siblings", "component", "components", "instance", "instances", "factory", "service", "services", "util", "utils", "helper", "helpers", "lib", "libs", "core", "callback", "listener", "listeners", "emit", "bind", "unbind", "read", "write", "open", "close", "send", "recv", "push", "pop", "shift", "unshift", "slice", "splice", "concat", "join", "split", "match", "test", "exec", "apply", "call", "wrap", "extend", "assign"]);

function isPlausibleHost(host) {
  const clean = String(host || "").toLowerCase();
  const labels = clean.split(".");
  const tld = labels[labels.length - 1] || "";
  if (!HOST_PATTERN.test(clean) || labels.length < 2) return false;
  if (!/^[a-z]{2,63}$/.test(tld) || LOW_VALUE_HOST_TLDS.has(tld) || FILE_EXTENSIONS.has(tld) || /\d/.test(tld)) return false;
  if (!/^[a-z0-9.-]+$/.test(clean) || clean.includes("..")) return false;
  return true;
}

function computeRelevance(record, query = {}, weights = GITHUB_RELEVANCE_WEIGHTS) {
  const evidence = new Set(record.evidence || []);
  const target = String(query?.target || "").toLowerCase();
  const keyword = String(query?.keywords?.[0] || "").toLowerCase();
  const haystack = `${record.full_name || ""} ${record.name || ""} ${record.owner || ""}`.toLowerCase();
  const deploymentContext = Boolean(target) && Boolean(haystack) && Boolean(haystack.includes(target) || (keyword && haystack.includes(keyword)));
  const hasExactDomainEvidence = [...evidence].some(item => String(item).startsWith("exact_domain"));
  let score = 0;
  for (const item of evidence) {
    if (item === "exact_repository_lookup" || item === "public_user_repository") { score = 100; break; }
    if (hasExactDomainEvidence && String(item).startsWith("keyword_code_match")) continue;
    if (item === "exact_domain_code_match") { score += (weights.exact_domain_code_match ?? 80) * sizeFactor(record.size); continue; }
    score += weights[item] ?? 0;
  }
  score = Math.min(100, score);
  const level = score >= STRONG_THRESHOLD ? "strong" : score >= MODERATE_THRESHOLD ? "moderate" : "weak";
  const scope = evidence.has("exact_domain_homepage") || (evidence.has("exact_domain_code_match") && deploymentContext) || evidence.has("github_pages_owner") || evidence.has("github_pages_canonical_repository") ? "exact_domain" : evidence.has("exact_domain_code_match") || evidence.has("exact_domain_repository_search") || evidence.has("exact_domain_project_search") ? "domain_search" : evidence.has("email_commit_search") || evidence.has("author_email_match") || evidence.has("committer_email_match") || evidence.has("contributor_email_match") ? "email_commit" : "keyword_only";
  return { score, level, scope, deployment_context: deploymentContext, note: "Relevance measures collected evidence, not ownership or maliciousness." };
}

function usage(platform) {
  const repository = platform === "github" || platform === "gitlab"
    ? `\n  node ${platform}-osint.js repository owner/repository [--folder <path>] [--limit <number>] [--json]`
    : "";
  const resultFlags = platform === "github" ? " [--include-all] [--include-bots]" : "";
  const resultOptions = platform === "github" ? "\n  --include-all    Include repositories scoring below 50 in results.json\n  --include-bots   Include bot and noreply addresses in results.json" : "";
  const emailUsage = platform === "github" || platform === "gitlab" ? `\n  node ${platform}-osint.js email <email> [--folder <path>] [--limit <number>] [--json]` : "";
  return `Usage:\n  node ${platform}-osint.js domain <domain> [keywords...] [--folder <path>] [--limit <number>] [--json]${resultFlags}\n  node ${platform}-osint.js user <username> [--folder <path>] [--limit <number>] [--json]${repository}${emailUsage}\n\nOptions:\n  --folder <path>  Output root (default: OUTPUT)\n  --limit <number> Maximum results per category (1-100, default: 20)\n  --json           Print the JSON intelligence summary to stdout${resultOptions}\n  --help           Display this help`;
}

function normalizeDomain(value) {
  if (typeof value !== "string" || value.length > 253 || /[\\/\0]/.test(value)) {
    throw new Error("Invalid domain: provide a hostname such as example.com");
  }
  let host;
  try {
    host = new URL(value.includes("://") ? value : `https://${value}`).hostname;
  } catch {
    throw new Error("Invalid domain: provide a hostname such as example.com");
  }
  host = host.toLowerCase().replace(/\.$/, "");
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) {
    throw new Error("Invalid domain: provide a hostname such as example.com");
  }
  return host;
}

function validateUsername(value, platform = "github") {
  const valid = platform === "github"
    ? typeof value === "string" && /^[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?$/i.test(value)
    : typeof value === "string" && value.length <= 255 && /^[a-z\d_](?:[a-z\d._-]*[a-z\d_-])?$/i.test(value) && !/\.(?:git|atom)$/i.test(value);
  if (!valid) throw new Error(`Invalid ${platform} username`);
  return value;
}

function validateRepository(value) {
  if (typeof value !== "string" || value.includes("..") || !/^[a-z\d_.-]+\/[a-z\d_.-]+$/i.test(value)) {
    throw new Error("Invalid repository: use owner/repository");
  }
  return value;
}

function validateEmail(value) {
  const valid = typeof value === "string" && /^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}$/i.test(value.trim());
  if (!valid) throw new Error("Invalid email: provide an address such as user@example.com");
  return value.trim();
}

function parseCli(argv, platform) {
  if (argv.includes("--help") || argv.includes("-h")) return { help: true };
  const positional = [];
  const options = { folder: "OUTPUT", limit: 20, json: false, includeAll: false, includeBots: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") options.json = true;
    else if (arg === "--include-all") options.includeAll = true;
    else if (arg === "--include-bots") options.includeBots = true;
    else if (arg === "--folder") {
      const value = argv[++i];
      if (!value || value.startsWith("--") || value.includes("\0")) throw new Error("--folder requires a valid path");
      options.folder = value;
    } else if (arg === "--limit") {
      const value = argv[++i];
      if (!/^\d+$/.test(value || "") || Number(value) < 1 || Number(value) > 100) {
        throw new Error("--limit must be an integer from 1 to 100");
      }
      options.limit = Number(value);
    } else if (arg.startsWith("--")) throw new Error(`Unknown option: ${arg}`);
    else positional.push(arg);
  }
  const [type, rawTarget, ...rawKeywords] = positional;
  if (!["domain", "user", "repository", "email"].includes(type) || !rawTarget) {
    throw new Error("A command and target are required. Use --help for usage.");
  }
  if ((options.includeAll || options.includeBots) && (platform !== "github" || (type !== "domain" && type !== "email"))) {
    throw new Error("--include-all and --include-bots are supported only for GitHub domain and email investigations");
  }
  if (type !== "domain" && rawKeywords.length) throw new Error(`${type} does not accept keywords`);
  const target = type === "domain" ? normalizeDomain(rawTarget)
    : type === "email" ? validateEmail(rawTarget)
      : type === "repository" ? validateRepository(rawTarget)
        : validateUsername(rawTarget, platform);
  const keywords = [...new Set(rawKeywords.map(x => x.trim()).filter(Boolean))];
  if (keywords.some(x => x.length > 100 || /[\0\r\n]/.test(x))) throw new Error("Keywords must be 1-100 characters without line breaks");
  return { help: false, type, target, keywords, ...options };
}

function sanitizeSegment(value) {
  const clean = String(value).normalize("NFKC").replace(/[^a-zA-Z0-9._-]+/g, "_").replace(/^\.+|\.+$/g, "").slice(0, 120);
  if (!clean || clean === "." || clean === "..") throw new Error("Target cannot be converted to a safe output directory");
  return clean;
}

function dateFolder(now = new Date()) {
  const pad = value => String(value).padStart(2, "0");
  return `${pad(now.getDate())}-${pad(now.getMonth() + 1)}-${now.getFullYear()}`;
}

function outputDirectory(root, platform, type, target, now = new Date()) {
  const rootPath = path.resolve(root);
  const plural = type === "repository" ? "repositories" : `${type}s`;
  const segment = type === "repository" ? target.replace("/", "__") : target;
  const result = path.resolve(rootPath, dateFolder(now), platform, plural, sanitizeSegment(segment));
  const relative = path.relative(rootPath, result);
  if (relative.startsWith("..") || path.isAbsolute(relative)) throw new Error("Unsafe output path rejected");
  return result;
}

function atomicWrite(file, content, mode = 0o600) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temporary = path.join(path.dirname(file), `.${path.basename(file)}.${process.pid}.${Date.now()}.tmp`);
  try {
    fs.writeFileSync(temporary, content, { encoding: "utf8", mode });
    fs.renameSync(temporary, file);
  } finally {
    if (fs.existsSync(temporary)) fs.unlinkSync(temporary);
  }
}

function canonicalUrl(value) {
  try {
    const url = new URL(value);
    url.hash = "";
    url.search = "";
    return url.toString().replace(/\/$/, "").toLowerCase();
  } catch { return String(value || "").toLowerCase(); }
}

function dedupeRepositories(items) {
  const map = new Map();
  for (const item of items) {
    const key = canonicalUrl(item.url || item.web_url || item.html_url);
    if (key && !map.has(key)) map.set(key, item);
  }
  return [...map.values()].sort((a, b) => canonicalUrl(a.url).localeCompare(canonicalUrl(b.url)));
}

function dedupeEmails(items) {
  const map = new Map();
  for (const item of items) {
    const value = typeof item === "string" ? item : item.email;
    const key = String(value || "").trim().toLowerCase();
    if (key && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(key) && !map.has(key)) map.set(key, typeof item === "string" ? key : { ...item, email: key });
  }
  return [...map.values()].sort((a, b) => String(a.email || a).localeCompare(String(b.email || b)));
}

function extractObservables(text) {
  const value = typeof text === "string" ? text : "";
  const emails = dedupeEmails(value.match(EMAIL_RE) || []);
  const urls = [...new Set((value.match(URL_RE) || []).map(x => x.replace(/[),.;]+$/, "")))].sort();
  const domains = new Set((value.match(HOST_RE) || []).map(x => x.toLowerCase()).filter(isPlausibleHost));
  for (const url of urls) { try { const hostname = new URL(url).hostname.toLowerCase(); if (isPlausibleHost(hostname)) domains.add(hostname); } catch {} }
  const ips = [...new Set((value.match(IP_RE) || []).filter(ip => net.isIP(ip) === 4))].sort();
  return { emails, urls, domains: [...domains].sort(), ips };
}

function inspectContent(text, context, collectedAt) {
  const indicators = [];
  const add = (severity, type, reason, evidence) => indicators.push({
    severity, type, reason, evidence: String(evidence).slice(0, 500), evidence_type: context.evidenceType || "file_content",
    source_url: context.sourceUrl, repository: context.repository, path: context.path || null, collected_at: collectedAt
  });
  const value = String(text || "");
  const forms = /<form\b[\s\S]{0,4000}?<\/form>/gi;
  for (const match of value.match(forms) || []) {
    const hasPassword = /type\s*=\s*["']?password/i.test(match);
    const action = match.match(/action\s*=\s*["']([^"']+)/i)?.[1] || null;
    if (hasPassword && action && /^https?:\/\//i.test(action)) add("medium", "external_credential_form", "A password form submits to an absolute external URL; manual review is required.", match.slice(0, 500));
    else if (hasPassword) add("low", "login_form", "A password input is present. This alone does not establish malicious intent.", match.slice(0, 500));
  }
  if (/\b(?:window\.)?location(?:\.href)?\s*=\s*["']https?:\/\//i.test(value)) add("low", "external_redirect", "Client-side code redirects to an absolute external URL.", value.match(/.{0,100}(?:window\.)?location.{0,250}/i)?.[0] || "redirect assignment");
  if (/(?:eval\s*\(|atob\s*\(|String\.fromCharCode\s*\().{0,300}(?:location|document|fetch|XMLHttpRequest)/is.test(value)) add("medium", "obfuscated_javascript", "Obfuscation-like JavaScript appears near browser or network operations.", value.match(/.{0,150}(?:eval|atob|fromCharCode).{0,300}/is)?.[0] || "obfuscated JavaScript");
  if (/<form\b[\s\S]{0,2500}?(?:login|sign[ -]?in|password|credential)/i.test(value) && /(?:fetch\s*\(|XMLHttpRequest|action\s*=)/i.test(value)) add("informational", "login_workflow", "Login-related form and submission logic are both present; context and authorization are unknown.", "login-related form with submission logic");
  const keyword = (context.keywords || []).find(term => term && value.toLowerCase().includes(term.toLowerCase()));
  if (keyword && /(?:login|sign[ -]?in|password|credential)/i.test(value)) add("informational", "keyword_login_reference", `Investigation keyword '${keyword}' appears with login-related content. This is not proof of impersonation or malicious intent.`, `keyword=${keyword}; login-related content present`);
  return indicators;
}

function addRelationshipIndicators(report) {
  const references = new Map();
  for (const repository of report.repositories) {
    for (const item of repository.observables?.urls || []) {
      if (!references.has(item.value)) references.set(item.value, []);
      references.get(item.value).push({ repository: repository.full_name, source_url: item.source_url, path: item.path });
    }
  }
  for (const [url, evidence] of references) {
    const repositories = [...new Set(evidence.map(x => x.repository))];
    if (repositories.length < 2) continue;
    report.indicators.push({ severity: "informational", type: "shared_url_reference", reason: "The same URL is referenced by multiple repositories. Shared references can be benign and do not establish common ownership.", evidence: JSON.stringify({ referenced_url: url, repositories, sources: evidence }).slice(0, 2000), evidence_type: "cross_repository_correlation", source_url: evidence[0].source_url, repository: repositories.join(", "), path: evidence[0].path || null, collected_at: report.collected_at });
  }
}

function baseReport(platform, query, collectedAt = new Date().toISOString()) {
  return { platform, query, collected_at: collectedAt, capabilities: null, users: [], repositories: [], emails: [], domains: [], indicators: [], errors: [], partial: false };
}

module.exports = { usage, normalizeDomain, validateUsername, validateRepository, validateEmail, parseCli, sanitizeSegment, dateFolder, outputDirectory, atomicWrite, canonicalUrl, dedupeRepositories, dedupeEmails, extractObservables, inspectContent, addRelationshipIndicators, computeRelevance, isPlausibleHost, sizeFactor, isBulkDataPath, GITHUB_RELEVANCE_WEIGHTS, GITLAB_RELEVANCE_WEIGHTS, baseReport };
