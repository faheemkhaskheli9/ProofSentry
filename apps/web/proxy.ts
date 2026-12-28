import { NextResponse, type NextRequest } from "next/server";
import { LOCALES, preferred } from "@/lib/locales";

export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;
  if (!LOCALES.some((locale) => pathname === `/${locale}` || pathname.startsWith(`/${locale}/`))) {
    if (pathname !== "/") return NextResponse.next();
    // A relative address keeps the visitor's own host whatever proxy is in front.
    return new NextResponse(null, {
      status: 307,
      headers: { Location: `/${preferred(request.headers.get("accept-language"))}`, Vary: "Accept-Language" },
    });
  }
  const nonce = btoa(crypto.randomUUID());
  const scripts = process.env.NODE_ENV === "development" ? " 'unsafe-eval'" : "";
  const policy = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${scripts}`,
    // Self-hosted styles only; no inline style element is used in production.
    `style-src 'self' ${scripts ? "'unsafe-inline'" : `'nonce-${nonce}'`}`,
    "img-src 'self' blob: data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", policy);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", policy);
  return response;
}

export const config = { matcher: ["/((?!_next/static|_next/image|v1/|.*\\..*).*)"] };
