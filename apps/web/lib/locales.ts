export const LOCALES = ["en", "ur", "ur-Latn"] as const;
export type Locale = (typeof LOCALES)[number];

export const NAMES: Record<Locale, string> = { en: "English", ur: "اردو", "ur-Latn": "Roman Urdu" };
export const direction = (locale: Locale) => (locale === "ur" ? "rtl" : "ltr");
export const isLocale = (value: string): value is Locale => (LOCALES as readonly string[]).includes(value);

export function preferred(header: string | null): Locale {
  for (const part of (header ?? "").split(",")) {
    const tag = part.split(";")[0]!.trim().toLowerCase();
    if (tag.startsWith("ur-latn")) return "ur-Latn";
    if (tag === "ur" || tag.startsWith("ur-")) return "ur";
    if (tag === "en" || tag.startsWith("en-")) return "en";
  }
  return "en";
}
