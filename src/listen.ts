// A second listener for an app, on this machine's tailnet addresses only, next to its own 127.0.0.1 server:
// the app opens from the user's other devices (a phone's browser, a laptop) at http://<machine>:<port>/, with
// the same handler behind it. Before the handler sees a request:
// - the peer: `Peers` (src/tailnet.ts) must name one of your own devices. That is the sign-in: no key, no
//   cookie, nothing to copy over or to steal from a browser.
// - the Host: one of this machine's tailnet names or addresses on that port, so a website's own name pointed
//   at this address (DNS rebinding) is refused.
// - writes: from the same origin only (Origin, Sec-Fetch-Site), so another site's page open on the phone
//   can't post to the app.
// The handler is told which device asked, so the app can keep some things to the desktop (agents, opening
// folders, restarting).
//
// Plain HTTP is enough for most apps: WireGuard encrypts and authenticates every packet between the devices.
// What it can't give is a secure context in the phone's browser (no microphone, no service worker, no
// "install app"). With `https: true` the listener serves TLS with the machine's Tailscale certificate
// (`tailscale cert`), fetched again daily and swapped in; when it can't get one (HTTPS off for the tailnet,
// this user not allowed to fetch it), it serves HTTP and says why, with what the user can do.
// Not `tailscale serve`: requests would then come from 127.0.0.1, and the app couldn't check the peer itself.

import {
  createServer as createHttp,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { createServer as createHttps, type Server as HttpsServer } from "node:https";
import {
  cliTailscale,
  type Device,
  Peers,
  type Self,
  self,
  type TailscaleRunner,
  tailnetHosts,
} from "./tailnet.ts";

/** A refusal: what to answer instead of the handler. */
export interface Refusal {
  status: number;
  headers: Record<string, string>;
  body: string;
}

const READS = ["GET", "HEAD"];

const escape = (s: string) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);

/** A 403 for a browser (a short page) or for a script (JSON). */
export function refusal(req: IncomingMessage, why: string, page: string): Refusal {
  return (req.headers.accept ?? "").includes("text/html")
    ? {
        status: 403,
        headers: { "content-type": "text/html; charset=utf-8" },
        body: `<!doctype html><meta charset="utf-8"><p style="font:16px sans-serif;margin:3em">${escape(page)}</p>`,
      }
    : {
        status: 403,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ error: `Access refused (${why})` }),
      };
}

/**
 * The Host and Origin rules of a listener on the tailnet: null when the request may go on, else the refusal.
 * `hosts` are its names and addresses with its port (`tailnetHosts`); the peer is checked apart.
 */
export function guardTailnet(
  req: IncomingMessage,
  hosts: string[],
  opts: { app?: string; https?: boolean } = {},
): Refusal | null {
  const app = opts.app ?? "This app";
  const method = req.method ?? "GET";
  if (!hosts.includes(req.headers.host ?? ""))
    return refusal(req, "address", `Open ${app} by its tailnet name.`);
  const scheme = opts.https ? "https" : "http";
  const origin = req.headers.origin;
  if (origin && !hosts.some((h) => origin === `${scheme}://${h}`))
    return refusal(req, "origin", `${app} refused a request from another site.`);
  if (!READS.includes(method) && req.headers["sec-fetch-site"] === "cross-site")
    return refusal(req, "origin", `${app} refused a request from another site.`);
  return null;
}

/** The refusal for a peer that isn't one of your own devices. */
export const notYourDevice = (req: IncomingMessage, app = "This app") =>
  refusal(req, "device", `${app} opens only from your own devices on the tailnet.`);

/** Called for each request that passed: `device` is the one of yours it came from. */
export type TailnetHandler = (req: IncomingMessage, res: ServerResponse, device: Device) => void;

export interface ListenOptions {
  /** The port, the same on each address; fixed, so the address on the phone keeps working. 0: any (tests). */
  port: number;
  /** The app's name, in the pages that refuse a request. */
  app?: string;
  /** Serve HTTPS with the machine's Tailscale certificate, for apps that need a secure context. */
  https?: boolean;
  /** Told each time the state changes (listening, stopped, HTTPS or not). */
  onChange?: (state: TailnetState) => void;
  /** While Tailscale is down or the port taken, how long before trying again (default a minute). */
  retryMs?: number;
  /** How often the certificate is fetched again (default a day; tailscaled renews it before it expires). */
  renewMs?: number;
  /** The Tailscale CLI (tests pass a fake). */
  run?: TailscaleRunner;
}

/** Where the listener is, as an app shows it. */
export interface TailnetState {
  /** The address to open on another device, once listening. */
  url: string | null;
  /** Why it isn't listening (yet): it tries again every minute. */
  error: string | null;
  /** Serving HTTPS. */
  https: boolean;
  /** With `https: true`, why it serves plain HTTP instead, and what the user can do about it. */
  httpsError: string | null;
  /** This machine on the tailnet, once found. */
  self: Self | null;
}

export interface TailnetListener {
  state(): TailnetState;
  close(): void;
}

/** The two steps that let an app serve HTTPS, as the user does them once. */
export const HTTPS_STEPS =
  "Turn on HTTPS in the Tailscale admin console (DNS page), and let this user fetch the certificate: " +
  "sudo tailscale set --operator=$USER";

interface Pair {
  cert: string;
  key: string;
}

/** The machine's certificate and key, from `tailscale cert` writing both to its output. */
export async function fetchCertificate(run: TailscaleRunner, name: string): Promise<Pair> {
  const out = await run(["cert", "--cert-file", "-", "--key-file", "-", name]);
  const blocks = out.match(/-----BEGIN ([A-Z ]+)-----[\s\S]+?-----END \1-----/g) ?? [];
  const cert = blocks.filter((b) => b.startsWith("-----BEGIN CERTIFICATE-----")).join("\n");
  const key = blocks.find((b) => /^-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(b));
  if (!cert || !key) throw new Error("Tailscale gave no certificate");
  return { cert: `${cert}\n`, key: `${key}\n` };
}

const listenOn = (server: Server | HttpsServer, port: number, host: string) =>
  new Promise<number>((done, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      const addr = server.address();
      done(typeof addr === "object" && addr ? addr.port : port);
    });
  });

/**
 * Listens on this machine's tailnet addresses (IPv4, and IPv6 when it can) and passes your own devices'
 * requests to `handler`. Never rejects: while Tailscale is down or the port taken, the state says why and
 * it tries again.
 */
export async function listen(handler: TailnetHandler, opts: ListenOptions): Promise<TailnetListener> {
  const run = opts.run ?? cliTailscale;
  const app = opts.app ?? "This app";
  let state: TailnetState = { url: null, error: "Starting", https: false, httpsError: null, self: null };
  const servers: (Server | HttpsServer)[] = [];
  let retry: ReturnType<typeof setTimeout> | undefined;
  let renew: ReturnType<typeof setInterval> | undefined;
  let closed = false;

  const set = (next: Partial<TailnetState>) => {
    state = { ...state, ...next };
    opts.onChange?.(state);
  };

  const stopServers = () => {
    clearInterval(renew);
    for (const s of servers.splice(0)) {
      s.close();
      s.closeAllConnections();
    }
  };

  const start = async () => {
    try {
      const me = await self(run);
      const peers = new Peers(run, me.user);
      let hosts: string[] = [];
      let pair: Pair | null = null;
      let httpsError: string | null = null;
      if (opts.https) {
        if (!me.certDomains.includes(me.dnsName))
          httpsError = `HTTPS is off for this tailnet, so ${app} serves plain HTTP. ${HTTPS_STEPS}.`;
        else
          try {
            pair = await fetchCertificate(run, me.dnsName);
          } catch (e) {
            httpsError = `${app} can't get this machine's certificate (${(e as Error).message}), so it serves plain HTTP. ${HTTPS_STEPS}.`;
          }
      }
      const serve = (req: IncomingMessage, res: ServerResponse) => {
        void (async () => {
          const device = await peers.device(req.socket.remoteAddress);
          const refused = device
            ? guardTailnet(req, hosts, { app, https: pair !== null })
            : notYourDevice(req, app);
          if (refused) {
            res.writeHead(refused.status, refused.headers);
            return res.end(refused.body);
          }
          handler(req, res, device!);
        })();
      };
      let at = opts.port;
      for (const [i, ip] of me.ips.entries()) {
        const s = pair ? createHttps({ cert: pair.cert, key: pair.key }, serve) : createHttp(serve);
        try {
          at = await listenOn(s, at, ip);
          servers.push(s);
        } catch (e) {
          if (i === 0) throw e; // the IPv4 address is the one that matters
        }
      }
      if (closed) return stopServers();
      hosts = tailnetHosts(me, at);
      if (pair) {
        // tailscaled renews the certificate before it expires (Let's Encrypt's last 90 days): take the new one
        renew = setInterval(
          () => {
            fetchCertificate(run, me.dnsName)
              .then((p) => {
                for (const s of servers) (s as HttpsServer).setSecureContext?.({ cert: p.cert, key: p.key });
              })
              .catch(() => {
                /* the one in use is still valid for weeks: tried again tomorrow */
              });
          },
          opts.renewMs ?? 24 * 60 * 60_000,
        );
        renew.unref?.();
      }
      set({
        url: `${pair ? "https" : "http"}://${me.dnsName}:${at}/`,
        error: null,
        https: pair !== null,
        httpsError,
        self: me,
      });
    } catch (e) {
      stopServers();
      const error =
        (e as NodeJS.ErrnoException).code === "EADDRINUSE"
          ? `Port ${opts.port} is taken`
          : (e as Error).message;
      set({ url: null, error, https: false });
      if (!closed) {
        retry = setTimeout(() => void start(), opts.retryMs ?? 60_000);
        retry.unref?.();
      }
    }
  };

  await start();
  return {
    state: () => state,
    close() {
      closed = true;
      clearTimeout(retry);
      stopServers();
    },
  };
}
