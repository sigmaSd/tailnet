// What Tailscale knows, read from the `tailscale` command's JSON: this machine on the tailnet (`self`), the
// user's own other devices (`devices`), and whether a peer's address is one of them (`Peers`). No dependency,
// no native code. Without Tailscale (not installed, stopped, logged out) `self` rejects with the reason and
// `devices` answers [], so an app carries on as it did without it.
//
// "Your own devices": a device of the same Tailscale user as this machine, and not tagged. Tagged devices are
// servers (owned by the tailnet, not a person), and devices shared in by someone else belong to their owner:
// neither is let in by the owner check.
//
// src/listen.ts serves on the tailnet with this check; an app with its own listener (llamatop's gateway) uses
// `Peers` directly.

import { execFile } from "node:child_process";

/** Runs the Tailscale CLI with `args`; its output, or a rejection. Tests pass a fake. */
export type TailscaleRunner = (args: string[]) => Promise<string>;

/** The real `tailscale` command. */
export const cliTailscale: TailscaleRunner = (args) =>
  new Promise((resolve, reject) =>
    execFile("tailscale", args, { timeout: 10_000, maxBuffer: 8 << 20 }, (error, stdout, stderr) =>
      error ? reject(new Error((stderr || error.message).trim())) : resolve(stdout),
    ),
  );

/** This machine on the tailnet. */
export interface Self {
  /** Its machine name (fedora-2): what an app calls it. */
  name: string;
  /** Its full MagicDNS name (fedora-2.tailXXXX.ts.net). */
  dnsName: string;
  /** Its Tailscale addresses, IPv4 first. */
  ips: string[];
  /** The Tailscale user that owns it: a device of the same user is one of "your own devices". */
  user: number;
  /** The names Tailscale can get an HTTPS certificate for: empty while HTTPS is off for the tailnet. */
  certDomains: string[];
}

/** One of your own devices, as `tailscale status` and `tailscale whois` describe it. */
export interface Device {
  /** Its machine name (pc, phone). */
  name: string;
  /** Its full MagicDNS name. */
  dnsName: string;
  /** Its Tailscale addresses, IPv4 first. */
  ips: string[];
  /** Its system as Tailscale says it: linux, windows, macOS, android, iOS… */
  os: string;
  /** Connected to the tailnet now (always true for the device a request came from). */
  online: boolean;
}

interface Node {
  DNSName?: string;
  HostName?: string;
  TailscaleIPs?: string[];
  UserID?: number;
  OS?: string;
  Online?: boolean;
  Tags?: string[] | null;
}

interface Status {
  BackendState?: string;
  Self?: Node;
  Peer?: Record<string, Node> | null;
  CertDomains?: string[] | null;
}

const ipv4First = (ips: string[] | undefined) =>
  [...(ips ?? [])].sort((a, b) => Number(a.includes(":")) - Number(b.includes(":")));

const dnsOf = (n: Node) => (n.DNSName ?? "").replace(/\.$/, "");

const device = (n: Node, online: boolean): Device => {
  const dnsName = dnsOf(n);
  return {
    name: dnsName.split(".")[0] || (n.HostName ?? ""),
    dnsName,
    ips: ipv4First(n.TailscaleIPs),
    os: n.OS ?? "",
    online,
  };
};

async function status(run: TailscaleRunner): Promise<Status & { Self: Node }> {
  const s = JSON.parse(await run(["status", "--json"])) as Status;
  if (s.BackendState !== "Running") throw new Error(`Tailscale is ${s.BackendState ?? "not running"}`);
  if (!s.Self) throw new Error("Tailscale gave no address for this machine");
  return s as Status & { Self: Node };
}

/** This machine on the tailnet; rejects with the reason there is none (not installed, stopped, logged out). */
export async function self(run: TailscaleRunner = cliTailscale): Promise<Self> {
  const s = await status(run);
  const dnsName = dnsOf(s.Self);
  const ips = ipv4First(s.Self.TailscaleIPs);
  if (!dnsName || !ips.length || !s.Self.UserID)
    throw new Error("Tailscale gave no address for this machine");
  return {
    name: dnsName.split(".")[0],
    dnsName,
    ips,
    user: s.Self.UserID,
    certDomains: (s.CertDomains ?? []).map((d) => d.replace(/\.$/, "")),
  };
}

const own = (n: Node, user: number | undefined) => user !== undefined && n.UserID === user && !n.Tags?.length;

/**
 * Your own other devices (same user, not tagged), online or not, this machine left out; [] without a tailnet.
 * An app looking for a server on them asks the online ones, and can say "pc is off" of the others.
 */
export async function devices(run: TailscaleRunner = cliTailscale): Promise<Device[]> {
  try {
    const s = await status(run);
    return Object.values(s.Peer ?? {})
      .filter((n) => own(n, s.Self.UserID) && dnsOf(n))
      .map((n) => device(n, n.Online === true));
  } catch {
    return []; /* no tailnet: nothing to find */
  }
}

/** The Host header values a listener on the tailnet answers to: this machine's names and addresses, on `port`. */
export function tailnetHosts(me: Self, port: number): string[] {
  return [me.name, me.dnsName, ...me.ips.map((ip) => (ip.includes(":") ? `[${ip}]` : ip))].map(
    (h) => `${h}:${port}`,
  );
}

const KEEP_YES = 5 * 60_000;
const KEEP_NO = 30_000;

/**
 * Answers "is this peer one of my own devices?" from `tailscale whois`, kept a while per address (5 minutes
 * when yes, 30 seconds when no, so a device just signed in isn't refused for long).
 */
export class Peers {
  readonly #run: TailscaleRunner;
  readonly #user: number;
  readonly #known = new Map<string, { device: Device | null; until: number }>();
  /** The clock, for tests. */
  now: () => number = () => Date.now();

  constructor(run: TailscaleRunner, user: number) {
    this.#run = run;
    this.#user = user;
  }

  /** The device at this address when it is one of your own, else null (another user's, tagged, not a peer). */
  async device(address: string | undefined): Promise<Device | null> {
    if (!address) return null;
    const ip = address.replace(/^::ffff:/, "");
    const known = this.#known.get(ip);
    if (known && known.until > this.now()) return known.device;
    let found: Device | null = null;
    try {
      const w = JSON.parse(await this.#run(["whois", "--json", ip])) as {
        Node?: {
          Name?: string;
          Addresses?: string[];
          Hostinfo?: { OS?: string };
          User?: number;
          Tags?: string[];
        };
      };
      const n = w.Node;
      if (n && n.User === this.#user && !n.Tags?.length)
        found = device(
          {
            DNSName: n.Name,
            TailscaleIPs: (n.Addresses ?? []).map((a) => a.replace(/\/\d+$/, "")),
            OS: n.Hostinfo?.OS,
          },
          true,
        );
    } catch {
      /* not a tailnet peer ("peer not found"), or Tailscale not answering: refused */
    }
    this.#known.set(ip, { device: found, until: this.now() + (found ? KEEP_YES : KEEP_NO) });
    return found;
  }

  /** Whether the peer at this address is one of your own devices. */
  async allowed(address: string | undefined): Promise<boolean> {
    return (await this.device(address)) !== null;
  }
}
