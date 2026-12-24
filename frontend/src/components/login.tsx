import { Lock } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { ApiError } from "@/lib/api";
import { signIn } from "@/lib/session";

function reason(e: unknown): string {
  const text = e instanceof Error ? e.message : String(e);
  if (text === "wrong admin token")
    return "That is not the admin token. Copy the whole line of the file and try again.";
  if (e instanceof ApiError && e.status === 429)
    return `Too many wrong tokens. ${text.slice(text.indexOf("try again")).replace(/^t/, "T")}.`;
  return text;
}

/** Shown in place of every page while reading needs a login; the address stays. */
export function LoginPage({ notice }: { notice: string | null }) {
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(notice);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(token);
    } catch (e) {
      setError(reason(e));
    }
    setBusy(false);
  }

  return (
    <main className="flex min-h-dvh items-center justify-center px-3 py-6 wrap-anywhere">
      <Card className="w-full max-w-md p-5">
        <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
          <Lock className="size-5 shrink-0 text-accent" aria-hidden />
          Log in to monaitoring
        </h1>
        <form onSubmit={(e) => void submit(e)} className="mt-4 flex flex-col gap-3">
          <label className="flex flex-col gap-1 text-sm">
            <span>Admin token</span>
            <input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              className="h-10 min-w-0 rounded-full border border-border bg-bg/50 px-4 outline-none focus:border-accent"
              autoComplete="current-password"
              autoFocus
              required
              aria-describedby="token-where"
              aria-invalid={error != null}
            />
          </label>
          <p id="token-where" className="text-sm text-fg-2">
            The token is in a file on the server:{" "}
            <code className="num">sudo cat /var/lib/monaitoring/admin-token</code> (container:{" "}
            <code className="num">sudo docker exec monaitoring cat /data/admin-token</code>). The log says where it is when
            monaitoring starts.
          </p>
          {error && (
            <p role="alert" className="text-sm text-bad">
              {error}
            </p>
          )}
          <Button type="submit" variant="default" disabled={busy}>
            {busy ? "Logging in..." : "Log in"}
          </Button>
        </form>
      </Card>
    </main>
  );
}
