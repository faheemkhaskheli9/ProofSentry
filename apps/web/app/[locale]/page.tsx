import { notFound } from "next/navigation";
import { Checker } from "@/components/checker";
import { Help } from "@/components/help";
import { isLocale } from "@/lib/locales";
import { translate } from "@/lib/strings";

export default async function Page({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const t = translate(locale);
  return (
    <>
      <h1 className="mt-4 text-3xl font-bold sm:text-4xl">{t("title")}</h1>
      <p className="mt-3 max-w-prose text-soft">{t("intro")}</p>
      <Checker key={locale} locale={locale} />
      <Help locale={locale} />
    </>
  );
}
