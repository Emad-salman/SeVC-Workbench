export type State = "checking" | "ready" | "disabled" | "unavailable" | "unknown" | "unreachable";
export interface Services { analysis: State; github: State; checked: string | null }

async function read(route: string): Promise<{status: number; data: Record<string, unknown>}> {
  const response = await fetch(route, {
    credentials: "omit", cache: "no-store", redirect: "error",
    signal: AbortSignal.timeout(6500)
  });
  return {status: response.status, data: await response.json()};
}

async function service(kind: "analysis" | "github"): Promise<State> {
  try {
    const {status, data} = await read(kind === "analysis" ? "/api/health" : "/api/github/status");
    if (data.error === "BACKEND_UNREACHABLE") return "unreachable";
    if (kind === "analysis") {
      if (status === 200 && data.ready === true && data.status === "ok") return "ready";
      if (status === 503 && data.ready === false && data.status === "unavailable") return "unavailable";
    } else if (status === 200) {
      if (data.enabled === false && data.ready === false) return "disabled";
      if (data.enabled === true && data.ready === true) return "ready";
      if (data.enabled === true && data.ready === false) return "unavailable";
    }
    return "unknown";
  } catch { return "unknown"; }
}

export async function readServices(): Promise<Services> {
  const [analysis, github] = await Promise.all([service("analysis"), service("github")]);
  return {analysis, github, checked: new Date().toLocaleTimeString("en-GB")};
}
