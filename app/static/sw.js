// Toont meldingen die de server stuurt. Er wordt niets bewaard.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("push", (e) => {
  let data = {};
  try { data = e.data.json(); } catch { /* lege melding */ }
  e.waitUntil(self.registration.showNotification(data.title || "Gate", { body: data.body || "", icon: "/icon.png" }));
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true })
    .then((list) => (list.length ? list[0].focus() : self.clients.openWindow("/"))));
});
