"use client";

import { useEffect, useState } from "react";
import { api, type Resources } from "@/lib/api";
import type { Locale } from "@/lib/locales";
import { translate } from "@/lib/strings";

export function Help({ locale }: { locale: Locale }) {
  const t = translate(locale);
  const [country, setCountry] = useState("");
  const [data, setData] = useState<Resources | "error" | null>(null);

  useEffect(() => {
    const abort = new AbortController();
    const query = new URLSearchParams({ locale, ...(country && { country }) });
    api<Resources>(`/v1/resources?${query}`, { signal: abort.signal })
      .then(setData)
      .catch(() => !abort.signal.aborted && setData("error"));
    return () => abort.abort();
  }, [locale, country]);

  return (
    <section id="help" aria-labelledby="help-title" className="mt-12">
      <h2 id="help-title" className="text-2xl font-bold">{t("help")}</h2>
      <p className="mt-2 text-soft">{t("helpIntro")}</p>
      {data === "error" && <p role="alert" className="mt-4 font-bold">{t("helpError")}</p>}
      {data && data !== "error" && (
        <>
          <div className="mt-4 divide-y divide-line/50 border-y border-line/50">
            {data.recovery.map((guide) => (
              <details key={guide.id}>
                <summary className="cursor-pointer py-3 font-bold">{guide.title}</summary>
                <ol className="list-decimal space-y-1.5 ps-6 pb-4">
                  {guide.steps.map((step) => <li key={step}>{step}</li>)}
                </ol>
              </details>
            ))}
          </div>
          <label htmlFor="country" className="mt-5 block font-bold">{t("country")}</label>
          <select id="country" className="field mt-1 max-w-xs" value={country} onChange={(event) => setCountry(event.target.value)}>
            <option value="">{t("noCountry")}</option>
            <option value="PK">{t("pakistan")}</option>
          </select>
          {country && data.generic_fallback && <p className="mt-3">{t("noContacts")}</p>}
          <ul className="mt-3 space-y-2">
            {data.contacts.map((contact) => (
              <li key={contact.id}>
                <a className="font-bold underline underline-offset-4" href={contact.url} rel="noreferrer noopener">{contact.name}</a>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
