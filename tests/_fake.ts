// A fake `tailscale` command for the tests: `status --json` as given, `whois --json <ip>` from a table of
// address → owner (and tags), `cert` from the fixture certificate (or refused). Every call is recorded.

import { readFileSync } from "node:fs";
import type { TailscaleRunner } from "../src/index.ts";

export const ME = 7953;
export const CERT = readFileSync(new URL("./fixtures/cert.pem", import.meta.url), "utf8");
export const KEY = readFileSync(new URL("./fixtures/key.pem", import.meta.url), "utf8");

export interface FakePeer {
  user: number;
  tags?: string[];
  name?: string;
  os?: string;
  online?: boolean;
}

export const status = (over: Record<string, unknown> = {}, peers: Record<string, FakePeer> = {}) =>
  JSON.stringify({
    BackendState: "Running",
    Self: { DNSName: "fedora-2.tail0.ts.net.", TailscaleIPs: ["fd7a::2", "100.64.0.1"], UserID: ME },
    Peer: Object.fromEntries(
      Object.entries(peers).map(([ip, p]) => [
        `nodekey:${ip}`,
        {
          DNSName: `${p.name ?? "peer"}.tail0.ts.net.`,
          HostName: p.name ?? "peer",
          TailscaleIPs: [ip],
          UserID: p.user,
          OS: p.os ?? "linux",
          Online: p.online ?? true,
          Tags: p.tags,
        },
      ]),
    ),
    CertDomains: null,
    ...over,
  });

export function fakeTailscale(
  peers: Record<string, FakePeer>,
  statusJson = status({}, peers),
  cert = "ok", // "ok", or the error `tailscale cert` gives
) {
  const calls: string[][] = [];
  const run: TailscaleRunner = (args) => {
    calls.push(args);
    if (args[0] === "status") return Promise.resolve(statusJson);
    if (args[0] === "cert")
      return cert === "ok" ? Promise.resolve(`${CERT}${KEY}`) : Promise.reject(new Error(cert));
    const ip = args[2];
    const peer = peers[ip];
    if (!peer) return Promise.reject(new Error("peer not found"));
    return Promise.resolve(
      JSON.stringify({
        Node: {
          Name: `${peer.name ?? "peer"}.tail0.ts.net.`,
          Addresses: [`${ip}/32`],
          Hostinfo: { OS: peer.os ?? "linux" },
          User: peer.user,
          Tags: peer.tags ?? null,
        },
      }),
    );
  };
  return { run, calls };
}
