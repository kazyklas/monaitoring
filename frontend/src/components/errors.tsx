// What people see when a part of the dashboard fails or a page does not exist. One broken
// part must never empty the whole page.

import { Component, useState, type ErrorInfo, type ReactNode } from "react";
import { Link, useRouteError } from "react-router";
import { Button } from "@/components/ui/button";
import { getToken } from "@/lib/api";
import { copyText } from "@/lib/clipboard";

// What Chrome, Firefox, Safari and Vite say when a script or style file cannot be loaded.
const LOAD_ERROR =
  /dynamically imported module|importing a module script failed|unable to preload css/i;

function messageOf(error: unknown): string {
  return error instanceof Error ? `${error.name}: ${error.message}` : String(error);
}

/** The text behind "Copy details", for a bug report. No token and no host name in it. */
export function errorDetails(error: unknown, componentStack = ""): string {
  let text = [
    messageOf(error),
    `page: ${window.location.pathname}${window.location.search}`,
    `time: ${new Date().toISOString()}`,
    `browser: ${navigator.userAgent}`,
    componentStack.trim(),
  ]
    .join("\n")
    .replaceAll(window.location.origin, "")
    .replace(/Bearer\s+[^\s"']+/g, "Bearer [removed]");
  let token = "";
  try {
    token = getToken();
  } catch {
    /* storage blocked: then there is no stored token either */
  }
  if (token) text = text.replaceAll(token, "[removed]");
  return text.slice(0, 4000); // cut last, so that no half token is left over
}

export function ErrorPanel({ error, componentStack }: { error: unknown; componentStack?: string }) {
  const [copied, setCopied] = useState<boolean | null>(null);
  const load = LOAD_ERROR.test(messageOf(error));
  const details = errorDetails(error, componentStack);
  return (
    <div role="alert" className="glass flex min-w-0 flex-col items-start gap-2 rounded-2xl p-4">
      <p className="font-semibold text-bad">This part could not be shown</p>
      {load && (
        <p className="text-sm">
          monaitoring was probably updated while this page was open. Reload the page. If that does
          not help, check that monaitoring is running.
        </p>
      )}
      <p className="num max-w-full text-xs break-all text-fg-2">
        {errorDetails(error).split("\n")[0].slice(0, 200)}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="default" onClick={() => window.location.reload()}>
          Reload
        </Button>
        <Button size="sm" onClick={() => void copyText(details).then(setCopied)}>
          Copy details
        </Button>
        <span className="text-xs text-fg-2" aria-live="polite">
          {copied === true && "Copied."}
          {copied === false && "The browser did not allow copying. Select the text below."}
        </span>
      </div>
      {copied === false && (
        <textarea
          readOnly
          aria-label="Error details"
          value={details}
          onFocus={(e) => e.currentTarget.select()}
          className="num h-32 w-full rounded-xl border border-border bg-bg/50 p-2 text-xs"
        />
      )}
    </div>
  );
}

type Props = { children: ReactNode; resetKey?: string };
type State = { failed: boolean; error: unknown; componentStack: string };

const FINE: State = { failed: false, error: null, componentStack: "" };

/**
 * An error boundary: a crash below it shows the panel in place of this part only. It only
 * catches errors from components below it, not from expressions the parent evaluates.
 */
export class Part extends Component<Props, State> {
  state = FINE;

  static getDerivedStateFromError(error: unknown): Partial<State> {
    return { failed: true, error };
  }

  componentDidCatch(_error: unknown, info: ErrorInfo) {
    this.setState({ componentStack: info.componentStack ?? "" });
  }

  componentDidUpdate(prev: Props, before: State) {
    // Another page was opened: try again. Not for the update that failed just now.
    if (before.failed && prev.resetKey !== this.props.resetKey) this.setState(FINE);
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return <ErrorPanel error={this.state.error} componentStack={this.state.componentStack} />;
  }
}

/** The router's errorElement: for what fails outside every Part, such as the layout. */
export function RouteError() {
  const error = useRouteError();
  return (
    <main className="mx-auto max-w-2xl p-4">
      <ErrorPanel error={error} />
    </main>
  );
}

export function NotFound({
  title,
  children,
  to = "/",
  back = "Back to the overview",
}: {
  title: string;
  children?: ReactNode;
  to?: string;
  back?: string;
}) {
  return (
    <div className="flex flex-col items-start gap-2">
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      {children && <p className="max-w-full text-sm break-all text-fg-2">{children}</p>}
      <Link to={to} className="text-sm font-medium text-accent hover:underline">
        {back}
      </Link>
    </div>
  );
}
