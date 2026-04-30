import { useState } from "react";
import { TabsContent } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  AlertTriangle,
  CheckCircle,
  XCircle,
  MinusCircle,
  ChevronDown,
  ChevronUp,
  Shield,
  Download,
  Loader2,
} from "lucide-react";
import { Tool } from "@modelcontextprotocol/sdk/types.js";
import { AuthDebuggerState, EMPTY_DEBUGGER_STATE } from "@/lib/auth-types";
import {
  runSecurityChecks,
  CheckResult,
  CheckStatus,
  Severity,
} from "@/utils/securityChecks";
import {
  exportAsJson,
  exportAsMarkdown,
  downloadReport,
  generateFilename,
  ReportMeta,
} from "@/utils/securityReportExport";

interface SecurityTabProps {
  transportType: "stdio" | "sse" | "streamable-http";
  sseUrl: string;
  command: string;
  args: string;
  tools: Tool[];
  requestHistory: { request: string; response?: string }[];
  authState?: AuthDebuggerState;
  isConnected: boolean;
  inspectorVersion: string;
}

const STATUS_ICON: Record<CheckStatus, React.ReactNode> = {
  pass: <CheckCircle className="w-4 h-4 text-green-500 shrink-0" />,
  fail: <XCircle className="w-4 h-4 text-red-500 shrink-0" />,
  warn: <AlertTriangle className="w-4 h-4 text-yellow-500 shrink-0" />,
  skip: <MinusCircle className="w-4 h-4 text-gray-400 shrink-0" />,
};

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300",
  high: "bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-300",
  medium:
    "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-300",
  low: "bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-300",
  info: "bg-gray-100 text-gray-700 dark:bg-gray-800 dark:text-gray-300",
};

const STATUS_BORDER: Record<CheckStatus, string> = {
  fail: "border-l-red-500",
  warn: "border-l-yellow-500",
  pass: "border-l-green-500",
  skip: "border-l-gray-300 dark:border-l-gray-600",
};

function CheckCard({ result }: { result: CheckResult }) {
  const [expanded, setExpanded] = useState(result.status === "fail");

  return (
    <div
      className={`border border-border rounded-md border-l-4 ${STATUS_BORDER[result.status]} bg-card`}
    >
      <button
        className="w-full flex items-center gap-3 px-4 py-3 text-left hover:bg-accent/30 transition-colors rounded-md"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
      >
        {STATUS_ICON[result.status]}
        <span className="flex-1 font-medium text-sm">{result.name}</span>
        <span
          className={`text-xs px-2 py-0.5 rounded-full font-medium ${SEVERITY_COLORS[result.severity]}`}
        >
          {result.severity}
        </span>
        {expanded ? (
          <ChevronUp className="w-4 h-4 text-muted-foreground shrink-0" />
        ) : (
          <ChevronDown className="w-4 h-4 text-muted-foreground shrink-0" />
        )}
      </button>
      {expanded && (
        <div className="px-4 pb-4 space-y-2 text-sm">
          <p className="text-muted-foreground">{result.description}</p>
          <div className="bg-muted/50 rounded p-3 space-y-2">
            <div>
              <span className="font-semibold">Finding: </span>
              <span>{result.details}</span>
            </div>
            {result.status !== "pass" && result.status !== "skip" && (
              <div>
                <span className="font-semibold">Recommendation: </span>
                <span>{result.recommendation}</span>
              </div>
            )}
          </div>
          <a
            href={`https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices#${result.docsSection}`}
            target="_blank"
            rel="noopener noreferrer"
            className="text-xs text-blue-500 hover:underline"
            onClick={(e) => e.stopPropagation()}
          >
            MCP Security Docs ↗
          </a>
        </div>
      )}
    </div>
  );
}

function SummaryBar({ results }: { results: CheckResult[] }) {
  const fail = results.filter((r) => r.status === "fail").length;
  const warn = results.filter((r) => r.status === "warn").length;
  const pass = results.filter((r) => r.status === "pass").length;
  const skip = results.filter((r) => r.status === "skip").length;

  return (
    <div className="flex flex-wrap gap-3 text-sm">
      {fail > 0 && (
        <span className="flex items-center gap-1.5 px-3 py-1 rounded-full bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300 font-medium">
          <XCircle className="w-3.5 h-3.5" />
          {fail} Failed
        </span>
      )}
      {warn > 0 && (
        <span className="flex items-center gap-1.5 px-3 py-1 rounded-full bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-300 font-medium">
          <AlertTriangle className="w-3.5 h-3.5" />
          {warn} Warning{warn !== 1 ? "s" : ""}
        </span>
      )}
      <span className="flex items-center gap-1.5 px-3 py-1 rounded-full bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300 font-medium">
        <CheckCircle className="w-3.5 h-3.5" />
        {pass} Passed
      </span>
      <span className="flex items-center gap-1.5 px-3 py-1 rounded-full bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-400 font-medium">
        <MinusCircle className="w-3.5 h-3.5" />
        {skip} Skipped
      </span>
    </div>
  );
}

export default function SecurityTab({
  transportType,
  sseUrl,
  command,
  args,
  tools,
  requestHistory,
  authState = EMPTY_DEBUGGER_STATE,
  isConnected,
  inspectorVersion,
}: SecurityTabProps) {
  const [results, setResults] = useState<CheckResult[]>([]);
  const [isRunning, setIsRunning] = useState(false);
  const [hasRun, setHasRun] = useState(false);
  const [exportFormat, setExportFormat] = useState<"markdown" | "json">(
    "markdown",
  );

  const handleRunChecks = () => {
    setIsRunning(true);
    setTimeout(() => {
      const checkResults = runSecurityChecks({
        transportType,
        sseUrl,
        command,
        args,
        tools,
        requestHistory,
        authState,
      });
      setResults(checkResults);
      setIsRunning(false);
      setHasRun(true);
    }, 0);
  };

  const handleExport = () => {
    const serverLabel =
      transportType === "stdio"
        ? command
          ? `${command} ${args}`.trim()
          : "stdio"
        : sseUrl || "unknown";

    const meta: ReportMeta = {
      serverLabel,
      transportType,
      timestamp: new Date().toISOString(),
      inspectorVersion,
    };

    if (exportFormat === "json") {
      const content = exportAsJson(results, meta);
      downloadReport(content, generateFilename("json"), "application/json");
    } else {
      const content = exportAsMarkdown(results, meta);
      downloadReport(content, generateFilename("markdown"), "text/markdown");
    }
  };

  // Group results by category
  const categories = hasRun ? [...new Set(results.map((r) => r.category))] : [];

  return (
    <TabsContent value="security">
      <div className="flex flex-col gap-4 p-4 max-w-4xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 flex-wrap">
          <div className="flex items-center gap-2">
            <Shield className="w-5 h-5 text-muted-foreground" />
            <div>
              <h2 className="text-lg font-semibold">Security Checks</h2>
              <p className="text-sm text-muted-foreground">
                Automated checks based on the{" "}
                <a
                  href="https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-blue-500 hover:underline"
                >
                  MCP Security Best Practices
                </a>
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {hasRun && (
              <>
                <Select
                  value={exportFormat}
                  onValueChange={(v) =>
                    setExportFormat(v as "markdown" | "json")
                  }
                >
                  <SelectTrigger className="w-32 h-9 text-sm">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="markdown">Markdown</SelectItem>
                    <SelectItem value="json">JSON</SelectItem>
                  </SelectContent>
                </Select>
                <Button variant="outline" size="sm" onClick={handleExport}>
                  <Download className="w-4 h-4 mr-2" />
                  Export Report
                </Button>
              </>
            )}
            <Button
              onClick={handleRunChecks}
              disabled={!isConnected || isRunning}
              size="sm"
            >
              {isRunning ? (
                <>
                  <Loader2 className="w-4 h-4 mr-2 animate-spin" />
                  Running...
                </>
              ) : (
                <>
                  <Shield className="w-4 h-4 mr-2" />
                  Run Security Checks
                </>
              )}
            </Button>
          </div>
        </div>

        {/* Not connected notice */}
        {!isConnected && (
          <div className="rounded-md border border-border bg-muted/40 p-4 text-sm text-muted-foreground">
            Connect to an MCP server to run security checks. Some checks
            (transport security, tool annotations, OAuth) require an active
            connection.
          </div>
        )}

        {/* Summary bar after run */}
        {hasRun && (
          <div className="flex flex-col gap-3">
            <SummaryBar results={results} />
          </div>
        )}

        {/* Results grouped by category */}
        {categories.map((category) => (
          <div key={category} className="flex flex-col gap-2">
            <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">
              {category}
            </h3>
            {results
              .filter((r) => r.category === category)
              .map((result) => (
                <CheckCard key={result.id} result={result} />
              ))}
          </div>
        ))}

        {/* Empty state before first run */}
        {!hasRun && isConnected && (
          <div className="flex flex-col items-center justify-center gap-3 py-12 text-center text-muted-foreground">
            <Shield className="w-10 h-10 opacity-30" />
            <p className="text-sm">
              Click <strong>Run Security Checks</strong> to scan for common MCP
              security misconfigurations.
            </p>
            <p className="text-xs max-w-sm">
              Checks cover transport security, OAuth/auth, session management,
              tool annotations, and scope minimization.
            </p>
          </div>
        )}
      </div>
    </TabsContent>
  );
}
