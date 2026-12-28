"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { LOCALES, NAMES, type Locale } from "@/lib/locales";

export function Languages({ locale, label }: { locale: Locale; label: string }) {
  const rest = usePathname().split("/").slice(2).join("/");
  return (
    <nav aria-label={label}>
      <ul className="flex gap-1">
        {LOCALES.map((option) => (
          <li key={option}>
            <Link href={`/${option}${rest && `/${rest}`}`} lang={option} hrefLang={option}
              aria-current={option === locale ? "true" : undefined}
              className="flex min-h-11 items-center rounded px-2.5 underline-offset-8 hover:underline aria-[current=true]:font-bold aria-[current=true]:underline">
              {NAMES[option]}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}
