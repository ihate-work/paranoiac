import { b64urlDecode } from "@paranoiac/key-provider";
import type { PushSubscription } from "@paranoiac/shared";

/**
 * WebPush subscription (device-only; not headless-testable). Registers the
 * service worker and subscribes with the relay's VAPID public key, returning a
 * subscription H hands to W so it can tickle this device on a pending request.
 */
export function pushAvailable(): boolean {
  return typeof navigator !== "undefined" && "serviceWorker" in navigator
    && "PushManager" in globalThis;
}

export async function registerServiceWorker(): Promise<ServiceWorkerRegistration> {
  return navigator.serviceWorker.register("/sw.js");
}

export async function subscribePush(
  reg: ServiceWorkerRegistration,
  vapidPublicKey: string,
): Promise<PushSubscription> {
  const existing = await reg.pushManager.getSubscription();
  const sub = existing ?? await reg.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: b64urlDecode(vapidPublicKey),
  });
  const json = sub.toJSON();
  if (!json.endpoint || !json.keys?.p256dh || !json.keys?.auth) {
    throw new Error("incomplete push subscription");
  }
  return { endpoint: json.endpoint, keys: { p256dh: json.keys.p256dh, auth: json.keys.auth } };
}
