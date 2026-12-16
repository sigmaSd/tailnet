import { expect, test } from "vite-plus/test";
import { devices, Peers, self, tailnetHosts } from "../src/index.ts";
import { fakeTailscale, ME, status } from "./_fake.ts";

test("self: this machine's names and addresses, IPv4 first; the reason while Tailscale is stopped", async () => {
  const me = await self(fakeTailscale({}).run);
  expect(me).toEqual({
    name: "fedora-2",
    dnsName: "fedora-2.tail0.ts.net",
    ips: ["100.64.0.1", "fd7a::2"],
    user: ME,
    certDomains: [],
  });
  expect(tailnetHosts(me, 8790)).toEqual([
    "fedora-2:8790",
    "fedora-2.tail0.ts.net:8790",
    "100.64.0.1:8790",
    "[fd7a::2]:8790",
  ]);
  await expect(self(fakeTailscale({}, status({ BackendState: "Stopped" })).run)).rejects.toThrow(
    "Tailscale is Stopped",
  );
  await expect(self(() => Promise.reject(new Error("tailscale: not found")))).rejects.toThrow("not found");
});

test("self: the names HTTPS certificates can be had for, once HTTPS is on", async () => {
  const me = await self(fakeTailscale({}, status({ CertDomains: ["fedora-2.tail0.ts.net"] })).run);
  expect(me.certDomains).toEqual(["fedora-2.tail0.ts.net"]);
});

test("devices: your own untagged devices, online or not; nothing without a tailnet", async () => {
  const { run } = fakeTailscale({
    "100.64.0.2": { user: ME, name: "pc" },
    "100.64.0.3": { user: ME, name: "phone", os: "android" },
    "100.64.0.4": { user: ME, name: "laptop", online: false },
    "100.1.1.1": { user: 42, name: "friend" }, // someone else's device shared into the tailnet
    "100.2.2.2": { user: ME, name: "server", tags: ["tag:server"] },
  });
  expect(await devices(run)).toEqual([
    { name: "pc", dnsName: "pc.tail0.ts.net", ips: ["100.64.0.2"], os: "linux", online: true },
    {
      name: "phone",
      dnsName: "phone.tail0.ts.net",
      ips: ["100.64.0.3"],
      os: "android",
      online: true,
    },
    { name: "laptop", dnsName: "laptop.tail0.ts.net", ips: ["100.64.0.4"], os: "linux", online: false },
  ]);
  expect(await devices(fakeTailscale({}, status({ BackendState: "NeedsLogin" })).run)).toEqual([]);
  expect(await devices(() => Promise.reject(new Error("tailscale: not found")))).toEqual([]);
});

test("Peers: only your own untagged devices get in, and the answer is kept a while", async () => {
  const { run, calls } = fakeTailscale({
    "100.64.0.2": { user: ME, name: "laptop" },
    "100.1.1.1": { user: 42 }, // someone else's device shared into the tailnet
    "100.2.2.2": { user: ME, tags: ["tag:server"] },
  });
  const peers = new Peers(run, ME);
  let now = 0;
  peers.now = () => now;
  expect(await peers.device("100.64.0.2")).toEqual({
    name: "laptop",
    dnsName: "laptop.tail0.ts.net",
    ips: ["100.64.0.2"],
    os: "linux",
    online: true,
  });
  expect(await peers.allowed("::ffff:100.64.0.2")).toBe(true); // an IPv4 peer on a dual-stack socket
  expect(await peers.allowed("100.1.1.1")).toBe(false);
  expect(await peers.allowed("100.2.2.2")).toBe(false);
  expect(await peers.allowed("192.168.1.20")).toBe(false); // not on the tailnet at all
  expect(await peers.allowed(undefined)).toBe(false);
  expect(calls.length).toBe(4);
  now = 4 * 60_000;
  await peers.allowed("100.64.0.2");
  expect(calls.length).toBe(4);
  now = 6 * 60_000;
  await peers.allowed("100.64.0.2");
  expect(calls.length).toBe(5);
});

test("Peers: Tailscale not answering refuses, and asks again soon", async () => {
  let up = false;
  const ok = fakeTailscale({ "100.64.0.5": { user: ME } }).run;
  const peers = new Peers((args) => (up ? ok(args) : Promise.reject(new Error("no tailscaled"))), ME);
  let now = 0;
  peers.now = () => now;
  expect(await peers.allowed("100.64.0.5")).toBe(false);
  up = true;
  expect(await peers.allowed("100.64.0.5")).toBe(false); // kept 30 s
  now = 31_000;
  expect(await peers.allowed("100.64.0.5")).toBe(true);
});
