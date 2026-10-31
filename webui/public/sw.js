// paranoiac service worker — receives payload-less WebPush "tickles" from the
// blind relay (W) and nudges the human to open the app and review a pending
// request. The request itself is fetched (and verified) in the page, not here.
self.addEventListener("push", (event) => {
  event.waitUntil(
    self.registration.showNotification("paranoiac", {
      body: "A consumer is requesting a token — tap to review.",
      tag: "paranoiac-request",
      requireInteraction: true,
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if ("focus" in client) return client.focus();
      }
      return self.clients.openWindow("/");
    }),
  );
});
