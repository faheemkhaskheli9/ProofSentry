import Link from "next/link";
import { notFound } from "next/navigation";
import { isLocale } from "@/lib/locales";
import { translate } from "@/lib/strings";

export default async function Privacy({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = translate(locale);
  return (
    <article className="max-w-prose">
      <h1 className="mt-4 text-3xl font-bold">{t("privacy")}</h1>
      {([["p1", "p1b"], ["p2", "p2b"], ["p3", "p3b"], ["p4", "p4b"]] as const).map(([title, body]) => (
        <section key={title} className="mt-6">
          <h2 className="text-xl font-bold">{t(title)}</h2>
          <p className="mt-1">{t(body)}</p>
        </section>
      ))}
      <p className="mt-8"><Link className="underline underline-offset-4" href={`/${locale}`}>{t("back")}</Link></p>
    </article>
  );
}
