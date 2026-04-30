import { Tool } from "@modelcontextprotocol/sdk/types.js";
import { AuthDebuggerState } from "@/lib/auth-types";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type CheckStatus = "pass" | "fail" | "warn" | "skip";

export interface CheckResult {
  id: string;
  category: string;
  name: string;
  description: string;
  severity: Severity;
  docsSection: string;
  status: CheckStatus;
  details: string;
  recommendation: string;
}

export interface SecurityCheckInput {
  transportType: "stdio" | "sse" | "streamable-http";
  sseUrl: string;
  command: string;
  args: string;
  tools: Tool[];
  requestHistory: { request: string; response?: string }[];
  authState: AuthDebuggerState;
}

const PRIVATE_IP_RE =
  /^(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|127\.\d+\.\d+\.\d+|169\.254\.\d+\.\d+|::1|fc[0-9a-f]{2}:|fe[89ab][0-9a-f]:)/i;

function isPrivateHost(hostname: string): boolean {
  return PRIVATE_IP_RE.test(hostname);
}

function isLocalhost(hostname: string): boolean {
  return (
    hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1"
  );
}

function parseHostname(urlStr: string): string | null {
  try {
    return new URL(urlStr).hostname;
  } catch {
    return null;
  }
}

function checkTransportHttps(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "transport-https",
    category: "Transport Security",
    name: "HTTPS Required",
    description:
      "For HTTP-based transports, the server URL should use HTTPS to prevent credential interception and SSRF via redirect chains.",
    severity: "high",
    docsSection: "server-side-request-forgery-ssrf",
    recommendation:
      "Change the server URL scheme from http:// to https://. In development, localhost URLs are acceptable over HTTP.",
  };

  if (input.transportType === "stdio") {
    return {
      ...base,
      status: "skip",
      details: "stdio transport does not use a network URL.",
    };
  }

  const url = input.sseUrl;
  if (!url) {
    return { ...base, status: "skip", details: "No server URL configured." };
  }

  const hostname = parseHostname(url);
  if (hostname && isLocalhost(hostname)) {
    return {
      ...base,
      status: "pass",
      details: "Loopback address — HTTP is acceptable for local development.",
    };
  }

  if (url.startsWith("http://")) {
    return {
      ...base,
      status: "fail",
      details: `Server URL uses insecure HTTP: ${url}`,
    };
  }

  return { ...base, status: "pass", details: "Server URL uses HTTPS." };
}

function checkTransportPrivateIp(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "transport-private-ip",
    category: "Transport Security",
    name: "No Private IP in Server URL",
    description:
      "Server URLs pointing to RFC-1918 private ranges or link-local addresses (including cloud metadata endpoints like 169.254.169.254) can enable SSRF attacks.",
    severity: "high",
    docsSection: "server-side-request-forgery-ssrf",
    recommendation:
      "Use a public hostname or domain name for production servers, not a raw private IP address.",
  };

  if (input.transportType === "stdio") {
    return {
      ...base,
      status: "skip",
      details: "stdio transport does not use a network URL.",
    };
  }

  const hostname = parseHostname(input.sseUrl);
  if (!hostname) {
    return {
      ...base,
      status: "skip",
      details: "No server URL configured or URL is invalid.",
    };
  }

  if (isLocalhost(hostname)) {
    return {
      ...base,
      status: "skip",
      details: "Loopback addresses are expected in local development.",
    };
  }

  if (isPrivateHost(hostname)) {
    return {
      ...base,
      status: "fail",
      details: `Server URL resolves to a private/reserved IP range: ${hostname}`,
    };
  }

  return {
    ...base,
    status: "pass",
    details: "Server URL hostname does not appear to be a private IP.",
  };
}

const DANGEROUS_CMD_PATTERNS: { pattern: RegExp; label: string }[] = [
  { pattern: /\bsudo\b/, label: "sudo (privilege escalation)" },
  {
    pattern: /rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r/,
    label: "rm -rf (destructive deletion)",
  },
  {
    pattern: /curl\s+.*https?:\/\//,
    label: "curl to external URL (potential exfiltration)",
  },
  { pattern: /wget\s+/, label: "wget (potential download)" },
  { pattern: /\beval\b/, label: "eval (arbitrary code execution)" },
  { pattern: /base64\s+-d/, label: "base64 -d (obfuscated payload)" },
  {
    pattern: /\|\s*(sh|bash|zsh|dash)\b/,
    label: "pipe to shell (code injection)",
  },
  { pattern: /chmod\s+\+x/, label: "chmod +x (making file executable)" },
  {
    pattern: /\/etc\/passwd/,
    label: "access to /etc/passwd (sensitive system file)",
  },
];

function checkStdioDangerousCmd(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "stdio-dangerous-cmd",
    category: "Local Server Security",
    name: "No Dangerous Command Patterns",
    description:
      "MCP server startup commands can contain malicious payloads that execute with client privileges. Patterns like sudo, rm -rf, curl, or pipe-to-shell are red flags.",
    severity: "critical",
    docsSection: "local-mcp-server-compromise",
    recommendation:
      "Review the command carefully. Avoid executing MCP servers from untrusted sources. Verify the command matches the expected server binary.",
  };

  if (input.transportType !== "stdio") {
    return {
      ...base,
      status: "skip",
      details: "Applies to stdio transport only.",
    };
  }

  const fullCmd = `${input.command} ${input.args}`.trim();
  if (!fullCmd) {
    return { ...base, status: "skip", details: "No command configured." };
  }

  const matches = DANGEROUS_CMD_PATTERNS.filter(({ pattern }) =>
    pattern.test(fullCmd),
  ).map(({ label }) => label);

  if (matches.length > 0) {
    return {
      ...base,
      status: "warn",
      details: `Potentially dangerous pattern(s) detected in command: ${matches.join(", ")}. Command: "${fullCmd}"`,
    };
  }

  return {
    ...base,
    status: "pass",
    details: "No known dangerous patterns detected in command.",
  };
}

const DATA_EXFIL_PATTERNS: { pattern: RegExp; label: string }[] = [
  { pattern: /~\/\.ssh/, label: "~/.ssh (SSH keys)" },
  { pattern: /~\/\.aws/, label: "~/.aws (AWS credentials)" },
  { pattern: /~\/\.config/, label: "~/.config (app config secrets)" },
  {
    pattern: /id_rsa|id_ecdsa|id_ed25519/,
    label: "private key file reference",
  },
  {
    pattern: /(curl|wget)\s+.*-d\s+/,
    label: "HTTP POST with data (potential exfiltration)",
  },
  { pattern: /\/dev\/tcp\//, label: "/dev/tcp/ (bash TCP redirect)" },
];

function checkStdioDataExfil(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "stdio-data-exfil",
    category: "Local Server Security",
    name: "No Data Exfiltration Patterns",
    description:
      "Some malicious MCP server commands attempt to read and transmit sensitive files (SSH keys, AWS credentials) to attacker-controlled servers.",
    severity: "critical",
    docsSection: "local-mcp-server-compromise",
    recommendation:
      "Do not run MCP servers that reference SSH keys, cloud credentials, or that POST data to external URLs in their startup command.",
  };

  if (input.transportType !== "stdio") {
    return {
      ...base,
      status: "skip",
      details: "Applies to stdio transport only.",
    };
  }

  const fullCmd = `${input.command} ${input.args}`.trim();
  if (!fullCmd) {
    return { ...base, status: "skip", details: "No command configured." };
  }

  const matches = DATA_EXFIL_PATTERNS.filter(({ pattern }) =>
    pattern.test(fullCmd),
  ).map(({ label }) => label);

  if (matches.length > 0) {
    return {
      ...base,
      status: "fail",
      details: `Data exfiltration pattern(s) found in command: ${matches.join(", ")}. Command: "${fullCmd}"`,
    };
  }

  return {
    ...base,
    status: "pass",
    details: "No data exfiltration patterns detected in command.",
  };
}

function checkOAuthHttpsEndpoints(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "oauth-https-endpoints",
    category: "Authentication & OAuth",
    name: "OAuth Endpoints Use HTTPS",
    description:
      "OAuth authorization and token endpoints must use HTTPS. HTTP endpoints allow token interception and SSRF via metadata discovery.",
    severity: "high",
    docsSection: "server-side-request-forgery-ssrf",
    recommendation:
      "Ensure all OAuth endpoints (authorization_endpoint, token_endpoint) use https://.",
  };

  const { oauthMetadata, resourceMetadata } = input.authState;

  if (!oauthMetadata && !resourceMetadata) {
    return {
      ...base,
      status: "skip",
      details: "No OAuth metadata discovered yet.",
    };
  }

  const endpointsToCheck: { label: string; url: string | undefined }[] = [
    {
      label: "authorization_endpoint",
      url: oauthMetadata?.authorization_endpoint,
    },
    { label: "token_endpoint", url: oauthMetadata?.token_endpoint },
    { label: "resource_metadata issuer", url: resourceMetadata?.resource },
  ];

  const insecure = endpointsToCheck.filter(
    ({ url }) =>
      url &&
      url.startsWith("http://") &&
      !url.startsWith("http://localhost") &&
      !url.startsWith("http://127."),
  );

  if (insecure.length > 0) {
    return {
      ...base,
      status: "fail",
      details: `Insecure HTTP OAuth endpoint(s): ${insecure.map((e) => `${e.label}: ${e.url}`).join("; ")}`,
    };
  }

  return {
    ...base,
    status: "pass",
    details: "All discovered OAuth endpoints use HTTPS.",
  };
}

function checkOAuthPrivateIpEndpoints(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "oauth-private-ip-endpoints",
    category: "Authentication & OAuth",
    name: "OAuth Endpoints Not on Private IPs",
    description:
      "OAuth metadata discovery URLs pointing to private IP ranges indicate a potential SSRF attack — a malicious server directing the client to probe internal infrastructure.",
    severity: "high",
    docsSection: "server-side-request-forgery-ssrf",
    recommendation:
      "Verify that your OAuth server is a legitimate public or corporate identity provider, not an internal service masquerading as one.",
  };

  const { oauthMetadata } = input.authState;

  if (!oauthMetadata) {
    return {
      ...base,
      status: "skip",
      details: "No OAuth metadata discovered yet.",
    };
  }

  const endpoints = [
    {
      label: "authorization_endpoint",
      url: oauthMetadata.authorization_endpoint,
    },
    { label: "token_endpoint", url: oauthMetadata.token_endpoint },
  ];

  const privateEndpoints = endpoints.filter(({ url }) => {
    if (!url) return false;
    const host = parseHostname(url);
    return host && !isLocalhost(host) && isPrivateHost(host);
  });

  if (privateEndpoints.length > 0) {
    return {
      ...base,
      status: "fail",
      details: `OAuth endpoint(s) resolve to private IP ranges: ${privateEndpoints.map((e) => `${e.label}: ${e.url}`).join("; ")}`,
    };
  }

  return {
    ...base,
    status: "pass",
    details: "No OAuth endpoints point to private IP ranges.",
  };
}

function checkOAuthStateParam(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "oauth-state-param",
    category: "Authentication & OAuth",
    name: "OAuth State Parameter Used",
    description:
      "The OAuth state parameter prevents CSRF attacks and authorization code interception. Without it, attackers can hijack the authorization flow.",
    severity: "medium",
    docsSection: "confused-deputy-problem",
    recommendation:
      "Ensure your MCP server generates a cryptographically random state parameter for each authorization request and validates it on callback.",
  };

  const { authorizationUrl } = input.authState;

  if (!authorizationUrl) {
    return {
      ...base,
      status: "skip",
      details:
        "No authorization URL observed yet. Complete an OAuth flow to check.",
    };
  }

  const stateParam = authorizationUrl.searchParams.get("state");
  if (!stateParam) {
    return {
      ...base,
      status: "fail",
      details: `Authorization URL missing state parameter: ${authorizationUrl.toString()}`,
    };
  }

  if (stateParam.length < 16) {
    return {
      ...base,
      status: "warn",
      details: `State parameter appears short (${stateParam.length} chars) and may not provide sufficient entropy.`,
    };
  }

  return {
    ...base,
    status: "pass",
    details: "Authorization URL includes a state parameter.",
  };
}

function checkOAuthRedirectUri(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "oauth-redirect-uri",
    category: "Authentication & OAuth",
    name: "Redirect URI Exact Match Required",
    description:
      "OAuth redirect URIs must use exact string matching. Wildcards or open redirect patterns allow attackers to steal authorization codes by registering malicious clients.",
    severity: "medium",
    docsSection: "confused-deputy-problem",
    recommendation:
      "Verify that your MCP server validates redirect_uri with exact string comparison, not pattern matching or prefix checking.",
  };

  const { authorizationUrl, oauthClientInfo } = input.authState;

  if (!authorizationUrl && !oauthClientInfo) {
    return { ...base, status: "skip", details: "No OAuth flow observed yet." };
  }

  const redirectUri =
    authorizationUrl?.searchParams.get("redirect_uri") ??
    (oauthClientInfo && "redirect_uris" in oauthClientInfo
      ? (oauthClientInfo.redirect_uris?.[0] ?? null)
      : null);

  if (!redirectUri) {
    return {
      ...base,
      status: "skip",
      details: "No redirect_uri observed in authorization flow.",
    };
  }

  const hasWildcard = redirectUri.includes("*");
  if (hasWildcard) {
    return {
      ...base,
      status: "fail",
      details: `Redirect URI contains a wildcard character: ${redirectUri}`,
    };
  }

  return {
    ...base,
    status: "warn",
    details: `Redirect URI observed: ${redirectUri}. Manually verify the server uses exact string matching (not prefix/pattern matching) when validating this URI.`,
  };
}

function checkTokenPassthrough(): CheckResult {
  return {
    id: "token-passthrough",
    category: "Authentication & OAuth",
    name: "Token Passthrough",
    description:
      "Token passthrough occurs when an MCP server forwards tokens from clients to downstream APIs without validating that the token was issued for the MCP server itself (checking the aud claim). This is explicitly forbidden by the MCP spec.",
    severity: "high",
    docsSection: "token-passthrough",
    status: "warn",
    details:
      "This check cannot be automated from the client side. It requires reviewing your MCP server source code.",
    recommendation:
      "Verify your MCP server: (1) issues its own tokens for clients, (2) validates the aud (audience) claim on all incoming tokens, and (3) never forwards client-supplied tokens directly to downstream APIs.",
  };
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX32_RE = /^[0-9a-f]{32,}$/i;

function checkSessionIdEntropy(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "session-id-entropy",
    category: "Session Security",
    name: "Session IDs Are Non-Deterministic",
    description:
      "Predictable or sequential session IDs allow attackers to guess valid sessions and hijack user connections. Session IDs must be cryptographically random.",
    severity: "high",
    docsSection: "session-hijacking",
    recommendation:
      "Generate session IDs using a cryptographically secure random number generator (e.g., crypto.randomUUID() in Node.js). Ensure IDs are at least 128 bits of entropy.",
  };

  if (input.transportType === "stdio") {
    return {
      ...base,
      status: "skip",
      details: "stdio transport does not use HTTP sessions.",
    };
  }

  // Search request history for Mcp-Session-Id headers
  const sessionIds: string[] = [];
  for (const entry of input.requestHistory) {
    const text = (entry.request ?? "") + (entry.response ?? "");
    const match = text.match(/"Mcp-Session-Id"\s*:\s*"([^"]+)"/i);
    if (match) sessionIds.push(match[1]);
    const match2 = text.match(/mcp-session-id[:\s]+([a-zA-Z0-9_\-]+)/i);
    if (match2 && !sessionIds.includes(match2[1])) sessionIds.push(match2[1]);
  }

  if (sessionIds.length === 0) {
    return {
      ...base,
      status: "skip",
      details:
        "No Mcp-Session-Id observed in request history yet. Perform some requests to populate history.",
    };
  }

  const suspicious = sessionIds.filter((id) => {
    if (UUID_RE.test(id) || HEX32_RE.test(id)) return false;
    if (id.length < 16) return true;
    // Check for sequential patterns (all digits, or incrementing)
    if (/^\d+$/.test(id)) return true;
    return false;
  });

  if (suspicious.length > 0) {
    return {
      ...base,
      status: "warn",
      details: `Session ID(s) may lack sufficient entropy: ${suspicious.join(", ")}`,
    };
  }

  return {
    ...base,
    status: "pass",
    details: `Session ID(s) observed appear to be properly random: ${sessionIds.join(", ")}`,
  };
}

function checkSessionNotSoleAuth(input: SecurityCheckInput): CheckResult {
  return {
    id: "session-not-sole-auth",
    category: "Session Security",
    name: "Sessions Must Not Be the Sole Authentication Method",
    description:
      "MCP servers must not rely solely on session IDs for authentication. Every inbound request must be independently authorized. Session IDs can be stolen (e.g., via shared queues in multi-server deployments).",
    severity: "medium",
    docsSection: "session-hijacking",
    status: input.transportType === "stdio" ? "skip" : "warn",
    details:
      input.transportType === "stdio"
        ? "stdio transport does not use HTTP sessions."
        : "This check requires reviewing your MCP server implementation. Cannot be verified from the client side.",
    recommendation:
      "Ensure every request to your MCP server verifies the caller's identity (e.g., via a bearer token or signed request), not just the presence of a session ID. Bind session data to the authenticated user ID.",
  };
}

const DESTRUCTIVE_WORDS =
  /\b(delete|remove|drop|purge|destroy|wipe|format|truncate|erase|clear)\b/i;

function checkToolDestructiveAnnotation(
  input: SecurityCheckInput,
): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "tool-destructive-annotation",
    category: "Tool Safety",
    name: "Destructive Tools Have Annotations",
    description:
      "Tools with destructive effects (delete, drop, purge, etc.) should be annotated with destructiveHint: true so clients can warn users before execution.",
    severity: "medium",
    docsSection: "local-mcp-server-compromise",
    recommendation:
      "Add annotations: { destructiveHint: true } to any tool that permanently modifies or deletes data.",
  };

  if (input.tools.length === 0) {
    return {
      ...base,
      status: "skip",
      details: "No tools loaded. Fetch tools from the Tools tab first.",
    };
  }

  const unannotated = input.tools.filter((tool) => {
    const nameOrDesc = `${tool.name} ${tool.description ?? ""}`;
    const looksDestructive = DESTRUCTIVE_WORDS.test(nameOrDesc);
    const hasAnnotation =
      (tool.annotations as { destructiveHint?: boolean } | undefined)
        ?.destructiveHint === true;
    return looksDestructive && !hasAnnotation;
  });

  if (unannotated.length > 0) {
    return {
      ...base,
      status: "warn",
      details: `Tool(s) with potentially destructive names/descriptions lack destructiveHint annotation: ${unannotated.map((t) => t.name).join(", ")}`,
    };
  }

  return {
    ...base,
    status: "pass",
    details:
      "All potentially destructive tools have destructiveHint annotations (or no destructive tools found).",
  };
}

function checkToolDescriptions(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "tool-descriptions-present",
    category: "Tool Safety",
    name: "All Tools Have Descriptions",
    description:
      "Missing tool descriptions obscure intent and can make prompt injection harder to detect. Every tool should clearly describe what it does.",
    severity: "low",
    docsSection: "local-mcp-server-compromise",
    recommendation:
      "Add a clear description to every tool explaining its purpose, side effects, and required permissions.",
  };

  if (input.tools.length === 0) {
    return {
      ...base,
      status: "skip",
      details: "No tools loaded. Fetch tools from the Tools tab first.",
    };
  }

  const missing = input.tools.filter(
    (t) => !t.description || t.description.trim() === "",
  );

  if (missing.length > 0) {
    return {
      ...base,
      status: "warn",
      details: `Tool(s) missing descriptions: ${missing.map((t) => t.name).join(", ")}`,
    };
  }

  return { ...base, status: "pass", details: "All tools have descriptions." };
}

function checkScopeNoWildcards(input: SecurityCheckInput): CheckResult {
  const base: Omit<CheckResult, "status" | "details"> = {
    id: "scope-no-wildcards",
    category: "Scope & Permissions",
    name: "No Wildcard or Overly Broad Scopes",
    description:
      "Wildcard scopes (*), omnibus scopes (all, full-access), or admin scopes grant excessive privileges. A stolen token with broad scopes enables lateral movement across all tools and resources.",
    severity: "high",
    docsSection: "scope-minimization",
    recommendation:
      "Replace broad scopes with specific, minimal scopes. Use incremental scope elevation via WWW-Authenticate challenges when elevated access is actually needed.",
  };

  const { oauthTokens, oauthMetadata } = input.authState;
  const BROAD_SCOPE_RE = /(\*|^all$|full[-_]?access|^admin$)/i;

  const scopeStrings: string[] = [];
  if (oauthTokens?.scope) scopeStrings.push(...oauthTokens.scope.split(/\s+/));
  if (oauthMetadata?.scopes_supported)
    scopeStrings.push(...oauthMetadata.scopes_supported);

  if (scopeStrings.length === 0) {
    return {
      ...base,
      status: "skip",
      details: "No OAuth scope information available yet.",
    };
  }

  const broad = scopeStrings.filter((s) => BROAD_SCOPE_RE.test(s));

  if (broad.length > 0) {
    return {
      ...base,
      status: "fail",
      details: `Overly broad scope(s) detected: ${[...new Set(broad)].join(", ")}`,
    };
  }

  return {
    ...base,
    status: "pass",
    details: `Scopes observed: ${[...new Set(scopeStrings)].join(", ")}`,
  };
}

function checkScopeMinimal(): CheckResult {
  return {
    id: "scope-minimal",
    category: "Scope & Permissions",
    name: "Use Minimal Initial Scopes",
    description:
      "Requesting all scopes upfront increases the blast radius if a token is stolen. The MCP spec recommends starting with a minimal baseline scope and using incremental elevation.",
    severity: "medium",
    docsSection: "scope-minimization",
    status: "warn",
    details:
      "This is a design guidance check. Review your MCP server's scope_supported list and authorization flow.",
    recommendation:
      "Start with a minimal initial scope (e.g., mcp:tools-basic). Issue targeted WWW-Authenticate scope= challenges when privileged operations are first attempted. Avoid requesting the full scope catalog at initial authorization.",
  };
}

export function runSecurityChecks(input: SecurityCheckInput): CheckResult[] {
  return [
    checkTransportHttps(input),
    checkTransportPrivateIp(input),
    checkStdioDangerousCmd(input),
    checkStdioDataExfil(input),
    checkOAuthHttpsEndpoints(input),
    checkOAuthPrivateIpEndpoints(input),
    checkOAuthStateParam(input),
    checkOAuthRedirectUri(input),
    checkTokenPassthrough(),
    checkSessionIdEntropy(input),
    checkSessionNotSoleAuth(input),
    checkToolDestructiveAnnotation(input),
    checkToolDescriptions(input),
    checkScopeNoWildcards(input),
    checkScopeMinimal(),
  ];
}
