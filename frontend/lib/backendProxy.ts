import { NextRequest, NextResponse } from "next/server";

function getBackendBaseUrl(): string {
  return (process.env.BACKEND_INTERNAL_URL || "http://localhost:8000").replace(/\/+$/, "");
}

export async function proxyToBackend(req: NextRequest): Promise<NextResponse> {
  const targetUrl = `${getBackendBaseUrl()}${req.nextUrl.pathname}${req.nextUrl.search}`;
  const forwardHeaders = new Headers();

  for (const name of ["accept", "authorization", "content-type", "cookie", "x-forwarded-for", "x-real-ip"]) {
    const val = req.headers.get(name);
    if (val) {
      forwardHeaders.set(name, val);
    }
  }

  const hasBody = req.method !== "GET" && req.method !== "HEAD";
  const body = hasBody ? await req.arrayBuffer() : undefined;

  let upstream: Response;
  try {
    upstream = await fetch(targetUrl, {
      method: req.method,
      headers: forwardHeaders,
      body,
      redirect: "manual",
    });
  } catch {
    return NextResponse.json(
      { detail: "Backend API service is temporarily unavailable." },
      { status: 502 }
    );
  }

  const resHeaders = new Headers();
  const contentType = upstream.headers.get("content-type");
  if (contentType) {
    resHeaders.set("content-type", contentType);
  }
  for (const headerName of ["x-content-type-options", "x-frame-options", "cache-control", "x-request-id"]) {
    const val = upstream.headers.get(headerName);
    if (val) {
      resHeaders.set(headerName, val);
    }
  }

  const res = new NextResponse(upstream.body, {
    status: upstream.status,
    headers: resHeaders,
  });

  const setCookies = typeof upstream.headers.getSetCookie === "function"
    ? upstream.headers.getSetCookie()
    : [];
  if (setCookies.length > 0) {
    for (const cookie of setCookies) {
      res.headers.append("set-cookie", cookie);
    }
  } else {
    const singleCookie = upstream.headers.get("set-cookie");
    if (singleCookie) {
      res.headers.append("set-cookie", singleCookie);
    }
  }

  return res;
}
