// The listener on 127.0.0.1, standing in for this machine's Tailscale address: the fake `tailscale` says it is.

import { afterEach, expect, test } from "vite-plus/test";
import { type IncomingMessage, request } from "node:http";
import { request as httpsRequest } from "node:https";
import { createServer } from "node:net";
import { type Device, guardTailnet, listen, type TailnetListener } from "../src/index.ts";
import { CERT, fakeTailscale, ME, status } from "./_fake.ts";

const req = (headers: Record<string, string>, method = "GET") => ({ headers, method }) as IncomingMessage;

test("guard: only this machine's tailnet names on the port, and same-origin writes", () => {
  const hosts = ["fedora-2:8790", "fedora-2.tail0.ts.net:8790", "100.64.0.1:8790", "[fd7a::2]:8790"];
  expect(guardTailnet(req({ host: "fedora-2:8790" }), hosts)).toBeNull();
  expect(guardTailnet(req({ host: "[fd7a::2]:8790" }), hosts)).toBeNull();
  // DNS rebinding: a website's own name pointed at this address
  expect(guardTailnet(req({ host: "evil.example:8790" }), hosts)?.status).toBe(403);
  expect(guardTailnet(req({ host: "fedora-2:8791" }), hosts)?.status).toBe(403);
  expect(guardTailnet(req({ host: "localhost:8790" }), hosts)?.status).toBe(403);
  const write = (headers: Record<string, string>, https = false) =>
    guardTailnet(req({ host: "fedora-2:8790", ...headers }, "POST"), hosts, { https });
  expect(write({ origin: "http://fedora-2:8790" })).toBeNull();
  expect(write({ origin: "http://100.64.0.1:8790" })).toBeNull();
  expect(write({ origin: "https://evil.example" })?.status).toBe(403);
  expect(write({ origin: "https://fedora-2:8790" })?.status).toBe(403);
  expect(write({ origin: "https://fedora-2.tail0.ts.net:8790" }, true)).toBeNull();
  expect(write({ origin: "http://fedora-2.tail0.ts.net:8790" }, true)?.status).toBe(403);
  expect(write({ "sec-fetch-site": "cross-site" })?.status).toBe(403);
  const page = guardTailnet(req({ host: "evil.example:8790", accept: "text/html" }), hosts, {
    app: "digest",
  });
  expect(page?.body).toContain("Open digest by its tailnet name.");
});

let open: TailnetListener | null = null;
afterEach(() => {
  open?.close();
  open = null;
});

const LOOPBACK = { DNSName: "fedora-2.tail0.ts.net.", TailscaleIPs: ["127.0.0.1"], UserID: ME };

async function start(
  owner: number,
  opts: { port?: number; https?: boolean; certDomains?: string[]; cert?: string; renewMs?: number } = {},
) {
  const tailscale = fakeTailscale(
    { "127.0.0.1": { user: owner, name: "laptop" } },
    status({ Self: LOOPBACK, CertDomains: opts.certDomains ?? null }),
    opts.cert,
  );
  const seen: Device[] = [];
  const changes: (string | null)[] = [];
  open = await listen(
    (r, res, device) => {
      seen.push(device);
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(`${r.method} ${r.url} from ${device.name}`);
    },
    {
      port: opts.port ?? 0,
      app: "digest",
      https: opts.https,
      run: tailscale.run,
      retryMs: 50,
      renewMs: opts.renewMs,
      onChange: (s) => changes.push(s.url),
    },
  );
  const at = Number(new URL(open.state().url ?? "http://x:0").port);
  return { listener: open, at, seen, changes, calls: tailscale.calls };
}

/** A request to the listener with the Host header a browser on the laptop would send. */
function call(port: number, path: string, headers: Record<string, string>, method = "GET") {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = request({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      let text = "";
      res.on("data", (c: Buffer) => (text += c.toString()));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, text }));
    });
    r.on("error", reject);
    r.end();
  });
}

test("listen: your own device reaches the handler by the machine's name, with no key; the handler knows which", async () => {
  const { listener, at, seen } = await start(ME);
  expect(listener.state()).toMatchObject({
    url: `http://fedora-2.tail0.ts.net:${at}/`,
    error: null,
    https: false,
    httpsError: null,
  });
  expect(listener.state().self?.name).toBe("fedora-2");
  const r = await call(at, "/day", { host: `fedora-2:${at}` });
  expect(r).toEqual({ status: 200, text: "GET /day from laptop" });
  expect(seen[0].dnsName).toBe("laptop.tail0.ts.net");
  // a name of someone else's pointed at this address (DNS rebinding)
  expect((await call(at, "/day", { host: `evil.example:${at}` })).status).toBe(403);
  // a write from another site's page open on the phone
  const write = await call(at, "/api/x", { host: `fedora-2:${at}`, origin: "https://evil.example" }, "POST");
  expect(write.status).toBe(403);
  expect(
    (await call(at, "/api/x", { host: `fedora-2:${at}`, origin: `http://fedora-2:${at}` }, "POST")).status,
  ).toBe(200);
});

test("listen: a device of another Tailscale user is refused, whatever it sends", async () => {
  const { at, seen } = await start(42);
  const page = await call(at, "/", { host: `fedora-2:${at}`, accept: "text/html" });
  expect([page.status, page.text]).toEqual([
    403,
    expect.stringContaining("digest opens only from your own devices"),
  ]);
  expect((await call(at, "/api/state", { host: `fedora-2:${at}` })).status).toBe(403);
  expect(seen).toEqual([]);
});

test("listen: a taken port is said and tried again", async () => {
  const taken = createServer();
  const port = await new Promise<number>((done) =>
    taken.listen(0, "127.0.0.1", () => done((taken.address() as { port: number }).port)),
  );
  const { listener, changes } = await start(ME, { port });
  expect(listener.state()).toMatchObject({ url: null, error: `Port ${port} is taken` });
  await new Promise<void>((done) => taken.close(() => done()));
  await expect
    .poll(() => listener.state().url, { timeout: 2000 })
    .toBe(`http://fedora-2.tail0.ts.net:${port}/`);
  expect(changes.at(-1)).toBe(`http://fedora-2.tail0.ts.net:${port}/`);
});

test("listen: Tailscale stopped is said, and nothing listens", async () => {
  const { run } = fakeTailscale({}, status({ BackendState: "Stopped" }));
  open = await listen(() => {}, { port: 0, run, retryMs: 60_000 });
  expect(open.state()).toMatchObject({ url: null, error: "Tailscale is Stopped", self: null });
});

/** An HTTPS request checked against the fixture certificate, as the phone's browser would by name. */
function callTls(port: number, path: string) {
  return new Promise<{ status: number; text: string }>((resolve, reject) => {
    const r = httpsRequest(
      {
        host: "127.0.0.1",
        servername: "fedora-2.tail0.ts.net",
        port,
        path,
        headers: { host: `fedora-2.tail0.ts.net:${port}` },
        ca: CERT,
      },
      (res) => {
        let text = "";
        res.on("data", (c: Buffer) => (text += c.toString()));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, text }));
      },
    );
    r.on("error", reject);
    r.end();
  });
}

test("listen: HTTPS with the machine's certificate when HTTPS is on, fetched again later", async () => {
  const { listener, at, calls } = await start(ME, {
    https: true,
    certDomains: ["fedora-2.tail0.ts.net"],
    renewMs: 50,
  });
  expect(listener.state()).toMatchObject({
    url: `https://fedora-2.tail0.ts.net:${at}/`,
    https: true,
    httpsError: null,
  });
  expect(calls).toContainEqual(["cert", "--cert-file", "-", "--key-file", "-", "fedora-2.tail0.ts.net"]);
  expect(await callTls(at, "/mic")).toEqual({ status: 200, text: "GET /mic from laptop" });
  await expect.poll(() => calls.filter((c) => c[0] === "cert").length, { timeout: 2000 }).toBeGreaterThan(1);
  expect((await callTls(at, "/again")).status).toBe(200);
});

test("listen: HTTPS off for the tailnet, or the certificate refused: plain HTTP, and why", async () => {
  const off = await start(ME, { https: true });
  expect(off.listener.state()).toMatchObject({
    url: `http://fedora-2.tail0.ts.net:${off.at}/`,
    https: false,
    httpsError: expect.stringContaining("HTTPS is off for this tailnet, so digest serves plain HTTP."),
  });
  expect((await call(off.at, "/", { host: `fedora-2:${off.at}` })).status).toBe(200);
  off.listener.close();
  const refused = await start(ME, {
    https: true,
    certDomains: ["fedora-2.tail0.ts.net"],
    cert: "Access denied: cert access denied",
  });
  expect(refused.listener.state()).toMatchObject({
    https: false,
    httpsError: expect.stringContaining(
      "can't get this machine's certificate (Access denied: cert access denied)",
    ),
  });
  expect(refused.listener.state().httpsError).toContain("sudo tailscale set --operator=$USER");
});
