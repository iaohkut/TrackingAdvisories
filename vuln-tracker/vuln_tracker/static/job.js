// Live log of a running job (Server-Sent Events). Text only: every value goes through textContent.
(function () {
  "use strict";
  var root = document.getElementById("job");
  if (!root || root.dataset.finished === "1") return;
  var log = document.getElementById("log");
  var LABELS = { tool: "Tool", output: "Kết quả", error: "Lỗi", text: "Claude", info: "", result: "Kết thúc" };

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function render(item) {
    var li = el("li", "ev ev-" + item.kind + (item.error ? " ev-failed" : ""));
    var head = (item.kind === "tool" ? item.tool : LABELS[item.kind]) || "";
    if (head) li.appendChild(el("div", "ev-head", head));
    li.appendChild(el(item.kind === "text" || item.kind === "info" ? "div" : "pre", "ev-body", item.text));
    if (item.meta) li.appendChild(el("div", "sub", item.meta));
    (item.denied || []).forEach(function (d) { li.appendChild(el("div", "warn-text", "Bị chặn: " + d)); });
    return li;
  }

  var source = new EventSource("/jobs/" + root.dataset.id + "/stream?after=" + root.dataset.after);
  source.onmessage = function (ev) {
    var atBottom = window.innerHeight + window.scrollY >= document.body.scrollHeight - 80;
    log.appendChild(render(JSON.parse(ev.data)));
    if (atBottom) window.scrollTo(0, document.body.scrollHeight);
  };
  source.addEventListener("done", function () {
    source.close();
    window.location.reload();
  });
})();
