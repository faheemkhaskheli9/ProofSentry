"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, finished, json, type Assessment, type Receipt } from "@/lib/api";
import type { Locale } from "@/lib/locales";
import { redact } from "@/lib/redact";
import { translate, type Key } from "@/lib/strings";
import { Cover, open, render, type Box } from "./cover";
import { Result } from "./result";

type Kind = "text" | "url" | "image";
type Draft = { kind: Kind; text: string; url: string; file: File | null; bitmap: ImageBitmap | null; boxes: Box[] };
type Phase = { name: "form" } | { name: "waiting"; id: string | null } | { name: "result"; result: Assessment };

const EMPTY: Draft = { kind: "text", text: "", url: "", file: null, bitmap: null, boxes: [] };
const LATEST = "proofsentry-latest";
// Kept only in this tab's memory, so changing the language does not lose what was typed.
const memory = { draft: EMPTY };

const wait = (seconds: number, signal: AbortSignal) =>
  new Promise<void>((done, stop) => {
    const timer = setTimeout(done, seconds * 1000);
    signal.addEventListener("abort", () => { clearTimeout(timer); stop(signal.reason); }, { once: true });
  });

/** Polls until the check ends, riding out short outages. */
async function follow(id: string, locale: Locale, first: number, signal: AbortSignal): Promise<Assessment> {
  let delay = first;
  let misses = 0;
  for (;;) {
    await wait(delay, signal);
    try {
      const result = await api<Assessment>(`/v1/assessments/${id}?locale=${locale}`, { signal });
      if (finished(result.status)) return result;
      delay = Math.max(1, result.poll_after_seconds);
      misses = 0;
    } catch (reason) {
      const passing = reason instanceof ApiError && (reason.status === 0 || reason.status >= 500);
      if (!passing || ++misses > 4) throw reason;
      delay = 2 ** misses;
    }
  }
}

export const explain = (error: unknown): Key => {
  const status = error instanceof ApiError ? error.status : 500;
  if (status === 0) return "offline";
  if (status === 429) return "quota";
  if (status === 404 || status === 410) return "expired";
  return status >= 500 ? "busy" : "rejected";
};

export function Checker({ locale }: { locale: Locale }) {
  const t = translate(locale);
  const [draft, setDraft] = useState<Draft>(memory.draft);
  const [consent, setConsent] = useState(false);
  const [phase, setPhase] = useState<Phase>({ name: "form" });
  const [error, setError] = useState<Key | null>(null);
  const [notice, setNotice] = useState<Key | null>(null);
  const running = useRef<AbortController | null>(null);
  const retry = useRef<string | null>(null);
  const alert = useRef<HTMLDivElement>(null);
  const progress = useRef<HTMLHeadingElement>(null);

  const change = (update: Partial<Draft>) => {
    retry.current = null;
    setDraft((current) => ({ ...current, ...update }));
    setError(null);
    setNotice(null);
  };

  const start = useCallback(async (submit: (signal: AbortSignal) => Promise<Receipt>) => {
    running.current?.abort();
    const abort = new AbortController();
    running.current = abort;
    setError(null);
    setNotice(null);
    setPhase({ name: "waiting", id: null });
    try {
      const receipt = await submit(abort.signal);
      sessionStorage.setItem(LATEST, receipt.assessment_id);
      setPhase({ name: "waiting", id: receipt.assessment_id });
      const result = await follow(receipt.assessment_id, locale, receipt.poll_after_seconds, abort.signal);
      setPhase({ name: "result", result });
    } catch (reason) {
      if (abort.signal.aborted) return;
      setPhase({ name: "form" });
      setError(explain(reason));
    }
  }, [locale]);

  useEffect(() => {
    const id = sessionStorage.getItem(LATEST);
    const abort = new AbortController();
    if (id) {
      running.current = abort;
      follow(id, locale, 0, abort.signal)
        .then((result) => setPhase({ name: "result", result }))
        .catch(() => !abort.signal.aborted && sessionStorage.removeItem(LATEST));
    }
    return () => { abort.abort(); running.current?.abort(); };
  }, [locale]);

  useEffect(() => { memory.draft = draft; }, [draft]);
  useEffect(() => { if (error) alert.current?.focus(); }, [error]);
  useEffect(() => { if (phase.name === "waiting") progress.current?.focus(); }, [phase.name]);

  async function choose(file: File | undefined) {
    draft.bitmap?.close();
    change({ file: null, bitmap: null, boxes: [] });
    if (!file) return;
    const bitmap = await open(file);
    if (bitmap) change({ file, bitmap, boxes: [] });
    else setError("badImage");
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    const { kind, text, url, file, bitmap, boxes } = draft;
    const link = url.trim();
    if (kind === "text" ? !text.trim() : kind === "url" ? !link : !file) return setError("needInput");
    if (kind === "url" && !/^https?:\/\/[^\s\\]+$/i.test(link)) return setError("needUrl");
    if (!consent) return setError("needConsent");
    const picture = kind === "image" ? await render(file!, bitmap!, boxes) : null;
    if (kind === "image" && !picture) return setError("badImage");
    retry.current ??= crypto.randomUUID();
    const key = { "Idempotency-Key": retry.current };
    await start(async (signal) => {
      await api("/v1/session", { method: "POST", signal });
      if (!picture) {
        const body = { kind, ...(kind === "text" ? { text } : { url: link }), processing_consent: true, locale };
        return api<Receipt>("/v1/assessments", { ...json(body, key), signal });
      }
      const form = new FormData();
      form.set("image", picture, "picture");
      form.set("processing_consent", "true");
      form.set("locale", locale);
      return api<Receipt>("/v1/assessments", { method: "POST", headers: key, body: form, signal });
    });
  }

  async function cancel(id: string) {
    running.current?.abort();
    sessionStorage.removeItem(LATEST);
    retry.current = null;
    setPhase({ name: "form" });
    setNotice("canceled");
    await api(`/v1/assessments/${id}/cancel`, { method: "POST" }).catch(() => undefined);
  }

  const reset = useCallback((message: Key | null) => {
    sessionStorage.removeItem(LATEST);
    retry.current = null;
    setDraft(EMPTY);
    setConsent(false);
    setNotice(message);
    setPhase({ name: "form" });
  }, []);

  if (phase.name === "waiting") {
    const id = phase.id;
    return (
      <section className="card mt-6" aria-busy="true">
        <h2 ref={progress} tabIndex={-1} role="status" className="text-xl font-bold outline-none">{t("checking")}</h2>
        <p className="mt-2 text-soft">{t("checkingNote")}</p>
        <progress className="mt-4 h-2 w-full" aria-label={t("checking")} />
        {id && <button type="button" className="quiet mt-4" onClick={() => cancel(id)}>{t("cancel")}</button>}
      </section>
    );
  }
  if (phase.name === "result") {
    return (
      <Result key={phase.result.assessment_id} locale={locale} result={phase.result} onReset={reset} onNotice={setNotice}
        onCorrect={(text) => start((signal) => api<Receipt>(`/v1/assessments/${phase.result.assessment_id}/corrections`,
          { ...json({ text, processing_consent: true, locale }, { "Idempotency-Key": crypto.randomUUID() }), signal }))} />
    );
  }

  const field = `input-${draft.kind}`;
  const described = `hint never${error ? " error" : ""}`;
  return (
    <form onSubmit={submit} noValidate className="card mt-6">
      <div aria-live="polite">{notice && <p className="mb-4 font-bold">{t(notice)}</p>}</div>
      {error && (
        <div ref={alert} id="error" role="alert" tabIndex={-1} className="mb-5 border-s-4 border-high ps-4">
          <p className="font-bold text-high">{t("errorTitle")}</p>
          <p>{t(error)}</p>
        </div>
      )}
      <fieldset>
        <legend className="font-bold">{t("what")}</legend>
        <div className="mt-2 flex flex-wrap gap-2">
          {(["text", "url", "image"] as const).map((kind) => (
            <label key={kind} className="flex min-h-11 cursor-pointer items-center gap-2 rounded-md border border-line px-4 has-checked:border-accent has-checked:font-bold has-checked:text-accent">
              <input type="radio" name="kind" value={kind} checked={draft.kind === kind} onChange={() => change({ kind })} className="accent-accent" />
              {t(kind)}
            </label>
          ))}
        </div>
      </fieldset>

      <label htmlFor={field} className="mt-5 block font-bold">{t(`${draft.kind}Label`)}</label>
      {draft.kind !== "image" && <p id="hint" className="hint">{t(`${draft.kind}Hint`)}</p>}
      {draft.kind === "text" && (
        <textarea id={field} dir="auto" rows={7} maxLength={20_000} className="field mt-2" value={draft.text} autoComplete="off"
          spellCheck={false} aria-describedby={described} onChange={(event) => change({ text: event.target.value })} />
      )}
      {draft.kind === "url" && (
        <input id={field} dir="ltr" type="text" inputMode="url" maxLength={4096} className="field mt-2" value={draft.url} autoComplete="off"
          autoCapitalize="none" spellCheck={false} aria-describedby={described} onChange={(event) => change({ url: event.target.value })} />
      )}
      {draft.kind === "image" && (
        <input key="file" id={field} type="file" accept="image/png,image/jpeg,image/webp" className="field mt-2" aria-describedby={described}
          onChange={(event) => choose(event.target.files?.[0])} />
      )}
      <p id="never" className="mt-2 text-sm font-bold">{t("never")}</p>
      {draft.kind === "text" && (
        <button type="button" className="quiet mt-3" disabled={!draft.text} onClick={() => {
          const text = redact(draft.text);
          const changed = text !== draft.text;
          change({ text });
          setNotice(changed ? "hidden" : "nothingHidden");
        }}>{t("hide")}</button>
      )}
      {draft.kind === "image" && draft.bitmap && (
        <Cover locale={locale} bitmap={draft.bitmap} boxes={draft.boxes} onChange={(boxes) => change({ boxes })} />
      )}

      <section aria-labelledby="notice-title" className="mt-6 border-t border-line/50 pt-5">
        <h2 id="notice-title" className="font-bold">{t("notice")}</h2>
        <p className="mt-1 text-sm">
          {t("noticeBody")} {draft.kind === "image" && t("noticePicture")}{" "}
          <Link className="underline underline-offset-4" href={`/${locale}/privacy`}>{t("privacy")}</Link>
        </p>
        <label className="mt-3 flex min-h-11 cursor-pointer items-center gap-3 font-bold">
          <input type="checkbox" className="size-5 accent-accent" checked={consent} onChange={(event) => setConsent(event.target.checked)} />
          {t("consent")}
        </label>
      </section>
      <button type="submit" className="primary mt-4 w-full sm:w-auto">{t("check")}</button>
    </form>
  );
}
