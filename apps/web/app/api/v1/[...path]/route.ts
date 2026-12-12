import { NextRequest } from "next/server";

export const dynamic = "force-dynamic";
export const maxDuration = 120;

async function proxy(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const base = process.env.SENTINEL_API_URL || "http://127.0.0.1:8000";
  const { path: parts } = await context.params;
  if (parts.some(part => part === "." || part === ".." || part.includes("/") || part.includes("\\"))) {
    return Response.json({detail:"Invalid API path"},{status:400});
  }
  const upstream = new URL("/api/v1/"+parts.map(encodeURIComponent).join("/"),base);
  upstream.search = request.nextUrl.search;
  const headers = new Headers();
  for (const name of ["authorization","content-type","x-api-key","idempotency-key","last-event-id"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name,value);
  }
  try {
    const init: RequestInit & { duplex?: "half" } = {
      method:request.method, headers, cache:"no-store", redirect:"manual", signal:request.signal,
    };
    if (request.body) {
      init.body = request.body;
      init.duplex = "half";
    }
    const response = await fetch(upstream,init);
    if (response.status >= 300 && response.status < 400) {
      return Response.json({detail:"Use the canonical API path"},{status:400});
    }
    const outgoing = new Headers({"Cache-Control":"no-store"});
    for (const name of ["content-type","retry-after","x-accel-buffering"]) {
      const value = response.headers.get(name);
      if (value) outgoing.set(name,value);
    }
    return new Response(response.body,{status:response.status,headers:outgoing});
  } catch {
    return Response.json({detail:"Sentinel API is unavailable."},{status:502});
  }
}

export { proxy as GET, proxy as POST, proxy as PUT, proxy as PATCH, proxy as DELETE };
