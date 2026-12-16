# @sigmasd/tailnet

Open your Node app from your phone or laptop with no password, while nobody else can open it.

Your app's web server listens on `127.0.0.1`, so only the computer it runs on can open it. This package adds a
second listener on the computer's [Tailscale](https://tailscale.com) address, and lets in only devices signed
in to your own Tailscale account. Your phone opens `http://my-pc:8731/` and gets the app; anyone else gets a
refusal page.

You need Tailscale on the computer and on your devices.

```sh
npm install @sigmasd/tailnet
```

```ts
import { listen } from "@sigmasd/tailnet";

// the same handler as your app's own server; `device` says which of your devices asked (device.name: "phone")
const tailnet = await listen((req, res, device) => handle(req, res), { port: 8731, app: "my-app" });

tailnet.state().url; // "http://my-pc.tailXXXX.ts.net:8731/": show it, or a QR code of it
```

- **Who gets in:** devices of the same Tailscale user as this computer; not tagged ones, and not ones someone
  else shared with you. It asks `tailscale whois` about each address.
- **Also refused:** requests by another host name (DNS rebinding), and writes from other websites' pages.
- **No dependencies:** it runs the `tailscale` command. With Tailscale missing or stopped, it says why and
  tries again every minute.
- **HTTPS:** `https: true` serves the computer's Tailscale certificate, for pages that need it (microphone,
  service worker). It needs HTTPS turned on for the tailnet and `sudo tailscale set --operator=$USER` once.
- **More:** `self()` is this computer, `devices()` lists your other devices, and `Peers` checks an address
  for an app with its own server.

## Build

Node 24 and pnpm: `pnpm install`, then `vp test`, `vp check`; `vp pack` writes what npm ships.

## License

MIT
