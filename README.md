# @sigmasd/tailnet

Your own devices on [Tailscale](https://tailscale.com), for a Node app: a desktop app opens from your phone or
laptop at `http://<pc>:<port>/`, and only your own devices get in, with no key to copy. The check is
`tailscale whois`: a device of the same Tailscale user as this machine, not tagged.

```sh
npm install @sigmasd/tailnet
```

```ts
import { devices, listen, self } from "@sigmasd/tailnet";

// a second listener on this machine's tailnet addresses, next to the app's own 127.0.0.1 server
const tailnet = await listen((req, res, device) => handle(req, res, { remote: device.name }), {
  port: 8731,
  app: "digest",
});
tailnet.state(); // { url: "http://pc.tailXXXX.ts.net:8731/", error: null, … }

await self(); // this machine: name, MagicDNS name, addresses, owner
await devices(); // your other devices, online or not
```

- No dependencies: it runs the `tailscale` command and reads its JSON. Without Tailscale (not installed,
  stopped, logged out), `devices()` is empty and `listen` says why and tries again every minute.
- The listener refuses other users' and tagged devices, requests by another name (DNS rebinding), and writes
  from other sites' pages.
- `https: true` serves the machine's Tailscale certificate, for pages that need a secure context (the
  microphone, a service worker). It needs HTTPS on for the tailnet (admin console, DNS page) and
  `sudo tailscale set --operator=$USER` once; without them it serves HTTP and says so.
- `Peers` for an app with its own listener: is this address one of my own devices?

## Build

Node 24 and pnpm: `pnpm install`, then `vp test`, `vp check`; `vp pack` writes what npm ships.

## License

MIT
