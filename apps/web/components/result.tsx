"use client";

import { useEffect, useRef, useState } from "react";
import { api, ApiError, json, type Assessment } from "@/lib/api";
import type { Locale } from "@/lib/locales";
import { translate, type Key } from "@/lib/strings";
import { explain } from "./checker";

const TONE = {
  high: "border-s-high text-high", elevated: "border-s-elevated text-elevated",
  limited: "border-s-limited text-limited", inconclusive: "border-s-inconclusive text-inconclusive",
};
const RATINGS = ["helpful", "unclear", "false_alarm", "missed_risk"] as const;
const BASIS: Record<string, Key> = { observed_fact: "observed_fact", heuristic: "heuristic", model_inference: "model_inference" };
const STATES: Record<string, Key> = {
  completed: "completed", unavailable: "unavailable", unsupported: "unsupported", skipped: "skipped", failed: "failedState",
};

type Props = { locale: Locale; result: Assessment; onCorrect: (text: string) => void; onReset: (message: Key | null) => void;
  onNotice: (message: Key) => void;
};

export function Result({ locale, result, onCorrect, onReset, onNotice }: Props) {
  const t = translate(locale);
  const heading = useRef<HTMLHeadingElement>(null);
  const [error, setError] = useState<Key | null>(null);
  const [text, setText] = useState(result.extracted_text ?? "");
  const tone = TONE[result.concern ?? "inconclusive"];
  const time = (value: string) => new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));

  useEffect(() => heading.current?.focus(), []);

  async function remove() {
    setError(null);
    try {
      let deletion = await api<{ deletion_id: string; state: string }>(`/v1/assessments/${result.assessment_id}`, { method: "DELETE" });
      onReset("deleting");
      for (let turn = 0; turn < 10 && deletion.state !== "completed"; turn++) {
        await new Promise((done) => setTimeout(done, 1500));
        deletion = await api(`/v1/deletions/${deletion.deletion_id}`);
      }
      if (deletion.state === "completed") onNotice("deleted");
    } catch (reason) {
      setError(explain(reason));
    }
  }

  return (
    <div className="mt-6 space-y-8">
      <section className={`rounded-lg border border-line/50 border-s-8 bg-card p-5 sm:p-6 ${tone.split(" ")[0]}`}>
        <h2 ref={heading} tabIndex={-1} className={`text-2xl font-bold outline-none sm:text-3xl ${tone.split(" ")[1]}`}>
          {result.concern_label ?? t("failed")}
        </h2>
        <p className="mt-2">{result.concern_note ?? t("failedNote")}</p>
        {result.recommended_actions.length > 0 && (
          <>
            <h3 className="mt-5 text-lg font-bold">{t("doFirst")}</h3>
            <ol className="mt-2 list-decimal space-y-2 ps-6 text-lg">
              {result.recommended_actions.map((action) => <li key={action.code}>{action.label}</li>)}
            </ol>
          </>
        )}
        {result.status === "partial" && <p className="mt-4 text-sm">{t("partial")}</p>}
        {result.parent_id && <p className="mt-2 text-sm">{t("revised")}</p>}
      </section>

      {result.concern && (
        <section aria-labelledby="why">
          <h2 id="why" className="text-xl font-bold">{t("why")}</h2>
          {result.findings.length === 0 && <p className="mt-2">{t("noFindings")}</p>}
          <ul className="mt-3 divide-y divide-line/50">
            {result.findings.map((finding, index) => (
              <li key={index} className="py-4">
                <p className="hint">{t(finding.severity)}</p>
                <h3 className="font-bold">{finding.title}</h3>
                <p className="mt-2"><bdi dir="auto" translate="no" className="evidence inline-block">{finding.redacted_excerpt}</bdi></p>
                <details className="mt-2 text-sm">
                  <summary className="min-h-8 cursor-pointer">{t("details")}</summary>
                  <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
                    <dt className="text-soft">{t("basis")}</dt>
                    <dd>{BASIS[finding.evidence_kind] ? t(BASIS[finding.evidence_kind]!) : finding.evidence_kind}</dd>
                    {finding.span && (
                      <>
                        <dt className="text-soft">{t("position")}</dt>
                        <dd>{t("characters")} <bdi dir="ltr">{finding.span[0] + 1}–{finding.span[1]}</bdi></dd>
                      </>
                    )}
                    <dt className="text-soft">{t("limits")}</dt><dd lang="en" dir="ltr">{finding.limitations}</dd>
                    <dt className="text-soft">{t("version")}</dt><dd><bdi dir="ltr">{finding.detector_version}</bdi></dd>
                    <dt className="text-soft">{t("time")}</dt><dd>{time(finding.observed_at)}</dd>
                  </dl>
                </details>
              </li>
            ))}
          </ul>
        </section>
      )}

      {result.extracted_text !== null && (
        <form onSubmit={(event) => { event.preventDefault(); if (text.trim()) onCorrect(text); }}>
          <h2 id="recognized" className="text-xl font-bold"><label htmlFor="corrected">{t("recognized")}</label></h2>
          <p id="recognized-hint" className="hint">{t("recognizedHint")}</p>
          <textarea id="corrected" dir="auto" rows={6} maxLength={20_000} spellCheck={false} aria-describedby="recognized-hint"
            className="field mt-2" value={text} onChange={(event) => setText(event.target.value)} />
          <button type="submit" className="quiet mt-2">{t("recheck")}</button>
        </form>
      )}
      {result.qr_codes.length > 0 && (
        <section aria-labelledby="qr">
          <h2 id="qr" className="text-xl font-bold">{t("qr")}</h2>
          <ul className="mt-2 space-y-2">
            {result.qr_codes.map((code) => <li key={code}><bdi dir="ltr" translate="no" className="evidence inline-block">{code}</bdi></li>)}
          </ul>
        </section>
      )}

      <section aria-labelledby="coverage">
        <h2 id="coverage" className="text-xl font-bold">{t("coverage")}</h2>
        <ul className="mt-2 divide-y divide-line/50">
          {result.checks.map((check) => (
            <li key={check.code} className="grid gap-x-4 py-2.5 sm:grid-cols-[1fr_auto]">
              <span>{check.label}</span>
              <span className="font-bold">{STATES[check.state] ? t(STATES[check.state]!) : check.state}</span>
              {check.explanation && <span className="hint sm:col-span-2">{check.explanation}</span>}
            </li>
          ))}
        </ul>
      </section>

      {result.concern && <Feedback locale={locale} id={result.assessment_id} />}

      <section aria-labelledby="data" className="border-t border-line/50 pt-6">
        <h2 id="data" className="text-xl font-bold">{t("yourData")}</h2>
        <p className="mt-1">{t("erasedAt")} <time dateTime={result.expires_at}>{time(result.expires_at)}</time></p>
        {error && <p role="alert" className="mt-2 font-bold text-high">{t(error)}</p>}
        <div className="mt-4 flex flex-wrap gap-3">
          <button type="button" className="primary" onClick={() => onReset(null)}>{t("again")}</button>
          <button type="button" className="quiet" onClick={remove}>{t("delete")}</button>
        </div>
      </section>
    </div>
  );
}

function Feedback({ locale, id }: { locale: Locale; id: string }) {
  const t = translate(locale);
  const [rating, setRating] = useState<string | null>(null);
  const [reuse, setReuse] = useState(false);
  const [message, setMessage] = useState<Key | null>(null);

  async function send(event: React.FormEvent) {
    event.preventDefault();
    try {
      await api(`/v1/assessments/${id}/feedback`, json({ rating, evidence_reuse: reuse }));
      setMessage("thanks");
    } catch (reason) {
      setMessage(reason instanceof ApiError && reason.status === 429 ? "feedbackLimit" : explain(reason));
    }
  }

  return (
    <form onSubmit={send}>
      <fieldset>
        <legend className="text-xl font-bold">{t("feedback")}</legend>
        <div className="mt-2 flex flex-wrap gap-x-6">
          {RATINGS.map((option) => (
            <label key={option} className="flex min-h-11 cursor-pointer items-center gap-2">
              <input type="radio" name="rating" className="accent-accent" checked={rating === option} onChange={() => setRating(option)} />
              {t(option)}
            </label>
          ))}
        </div>
      </fieldset>
      <label className="mt-1 flex cursor-pointer items-start gap-3 text-sm">
        <input type="checkbox" className="mt-1 size-5 shrink-0 accent-accent" checked={reuse} onChange={(event) => setReuse(event.target.checked)} />
        {t("reuse")}
      </label>
      <button type="submit" className="quiet mt-3 disabled:opacity-60" disabled={!rating}>{t("sendFeedback")}</button>
      <p role="status" className="mt-2">{message && t(message)}</p>
    </form>
  );
}
