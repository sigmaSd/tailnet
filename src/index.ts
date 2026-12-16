// @sigmasd/tailnet: your own devices on Tailscale, for a Node app.
//   self()        this machine on the tailnet (src/tailnet.ts)
//   devices()     your own other devices, online or not
//   Peers         is this address one of your own devices? (`tailscale whois`)
//   listen()      a second listener on the tailnet addresses that lets in only your own devices, HTTPS when
//                 asked (src/listen.ts)

export {
  cliTailscale,
  type Device,
  devices,
  Peers,
  type Self,
  self,
  type TailscaleRunner,
  tailnetHosts,
} from "./tailnet.ts";
export {
  fetchCertificate,
  guardTailnet,
  HTTPS_STEPS,
  listen,
  type ListenOptions,
  notYourDevice,
  type Refusal,
  refusal,
  type TailnetHandler,
  type TailnetListener,
  type TailnetState,
} from "./listen.ts";
