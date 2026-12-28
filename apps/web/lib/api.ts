export type Status = "queued" | "running" | "completed" | "partial" | "failed" | "canceled" | "deleting" | "deleted";
export type Receipt = { assessment_id: string; status: Status; poll_after_seconds: number };
export type Finding = {
  code: string; title: string; severity: "high" | "medium" | "low" | "info"; evidence_kind: string;
  redacted_excerpt: string; span: [number, number] | null; source_ref: string; observed_at: string;
  detector_version: string; limitations: string;
};
export type Check = {
  code: string; label: string; state: string; reason: string | null; explanation: string | null;
  mandatory: boolean; detector_version: string; observed_at: string;
};
export type Assessment = Receipt & {
  input_type: "text" | "url" | "image"; parent_id: string | null; language: string | null;
  concern: "high" | "elevated" | "limited" | "inconclusive" | null;
  concern_label: string | null; concern_note: string | null; findings: Finding[]; checks: Check[];
  recommended_actions: { code: string; label: string }[]; policy_version: string | null;
  guidance_version: string; guidance_review: string; generated_at: string | null; expires_at: string;
  extracted_text: string | null; qr_codes: string[]; correctable_until: string | null;
};
export type Resources = {
  generic_fallback: boolean; contacts: { id: string; name: string; url: string }[];
  recovery: { id: string; title: string; steps: string[] }[];
};

export class ApiError extends Error {
  constructor(readonly status: number) {
    super(`HTTP ${status}`);
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, { credentials: "same-origin", cache: "no-store", ...init });
  } catch (error) {
    if (init.signal?.aborted) throw error;
    throw new ApiError(0);
  }
  if (!response.ok) throw new ApiError(response.status);
  return (await response.json()) as T;
}

export const json = (body: unknown, headers: Record<string, string> = {}): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json", ...headers },
  body: JSON.stringify(body),
});

export const finished = (status: Status) => status !== "queued" && status !== "running";
