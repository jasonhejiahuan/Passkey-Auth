import english from "../../jstu_passkey/locales/en.json";

export const defaultLocale = "zh-CN";
export type Locale = typeof defaultLocale | "en";

const messages: Readonly<Record<string, string>> = english;
const languagePreference = /^(\*|[a-z]{1,8}(?:-[a-z0-9]{1,8})*)(?:\s*;\s*q=(0(?:\.\d{0,3})?|1(?:\.0{0,3})?))?$/i;

export function selectLocale(header: string | null): Locale {
  let locale: Locale = defaultLocale;
  let bestQuality = 0;
  for (const item of (header ?? "").split(",")) {
    const match = languagePreference.exec(item.trim());
    if (!match) continue;
    const quality = Number(match[2] ?? 1);
    if (quality <= bestQuality) continue;
    const language = match[1].toLowerCase().split("-", 1)[0];
    if (language !== "zh" && language !== "en") continue;
    locale = language === "en" ? "en" : defaultLocale;
    bestQuality = quality;
  }
  return locale;
}

export function translate(locale: Locale, message: unknown): unknown {
  return locale === "en" && typeof message === "string" && Object.hasOwn(messages, message)
    ? messages[message]
    : message;
}

export function text(locale: Locale, message: string): string {
  return translate(locale, message) as string;
}

export function languageHeaders(locale: Locale): HeadersInit {
  return { "Content-Language": locale, Vary: "Accept-Language" };
}
