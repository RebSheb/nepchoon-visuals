(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.AuditGraphLayout = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  function shortLabel(value, limit) {
    const text = String(value || "");
    const cap = limit || 30;
    if (text.length <= cap) return text;
    const room = Math.max(cap - 1, 4);
    const prefix = Math.min(4, Math.max(2, room - 4));
    const suffix = room - prefix;
    return `${text.slice(0, prefix)}…${text.slice(text.length - suffix)}`;
  }

  return { shortLabel };
});
