import type { Metadata, Viewport } from "next";
import { headers } from "next/headers";
import Link from "next/link";
import { notFound } from "next/navigation";
import "@fontsource/atkinson-hyperlegible/400.css";
import "@fontsource/atkinson-hyperlegible/700.css";
import "@fontsource/noto-nastaliq-urdu/arabic-400.css";
import "@fontsource/noto-nastaliq-urdu/arabic-700.css";
import "../globals.css";
import { Languages } from "@/components/languages";
import { direction, isLocale } from "@/lib/locales";
import { translate } from "@/lib/strings";

type Props = { children: React.ReactNode; params: Promise<{ locale: string }> };

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#f4f7f6" },
    { media: "(prefers-color-scheme: dark)", color: "#0f1a1d" },
  ],
};

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { locale } = await params;
  if (!isLocale(locale)) return {};
  const t = translate(locale);
  return {
    title: `ProofSentry: ${t("title")}`,
    description: t("intro"),
    referrer: "no-referrer",
    // Suspicious numbers and addresses must never become tappable.
    formatDetection: { telephone: false, email: false, address: false, date: false, url: false },
  };
}

export default async function Layout({ children, params }: Props) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  await headers(); // Rendered per request so every script carries this request's nonce.
  const t = translate(locale);
  return (
    <html lang={locale} dir={direction(locale)}>
      <body>
        <a href="#main" className="sr-only focus:not-sr-only focus:block focus:p-3">{t("skip")}</a>
        <header className="mx-auto flex max-w-3xl flex-wrap items-center justify-between gap-3 px-4 py-4">
          <Link href={`/${locale}`} dir="ltr" className="font-sans text-xl font-bold tracking-tight">ProofSentry</Link>
          <Languages locale={locale} label={t("language")} />
        </header>
        <main id="main" tabIndex={-1} className="mx-auto max-w-3xl px-4 pb-10 outline-none">{children}</main>
        <footer className="mx-auto max-w-3xl border-t border-line/50 px-4 py-6 text-sm text-soft">
          <p>{t("footer")}</p>
          {locale !== "en" && <p className="mt-2">{t("review")}</p>}
          <p className="mt-2 flex gap-5">
            <Link className="underline underline-offset-4" href={`/${locale}/privacy`}>{t("privacy")}</Link>
            <Link className="underline underline-offset-4" href={`/${locale}#help`}>{t("help")}</Link>
          </p>
        </footer>
      </body>
    </html>
  );
}
