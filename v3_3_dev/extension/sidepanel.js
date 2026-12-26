const tokenInput = document.getElementById("token");
const statusBox = document.getElementById("status");
const resultBox = document.getElementById("result");
let pollTimer = null;
let pollInFlight = false;

chrome.storage.local.get(["vibesecToken"], (data) => {
  tokenInput.value = data.vibesecToken || "";
  statusBox.textContent = data.vibesecToken ? "Pairing token saved locally." : "Not paired.";
  if (data.vibesecToken) startCommandPolling();
});

function token() {
  return tokenInput.value.trim();
}

async function vibesec(path, body) {
  const options = {
    method: body ? "POST" : "GET",
    headers: {"X-VibeSec-Token": token()}
  };
  if (body) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch("http://127.0.0.1:8890" + path, options);
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.error || ("VibeSec HTTP " + response.status));
  return payload;
}

document.getElementById("save").addEventListener("click", () => {
  const value = token();
  if (value.length < 32) {
    statusBox.textContent = "That token looks incomplete.";
    return;
  }
  chrome.storage.local.set({vibesecToken: value}, () => {
    statusBox.textContent = "Paired locally. Attach a target tab to begin.";
    startCommandPolling();
  });
});

document.getElementById("inspect").addEventListener("click", async () => {
  if (!token()) {
    statusBox.textContent = "Pair VibeSec first.";
    return;
  }
  statusBox.textContent = "Attaching the active tab…";
  try {
    const tabs = await chrome.tabs.query({active: true, currentWindow: true});
    const tab = tabs && tabs[0];
    if (!tab || !Number.isInteger(tab.id) || !tab.url || !/^https?:/.test(tab.url)) {
      throw new Error("The active tab is not a normal HTTP or HTTPS page.");
    }
    const injected = await chrome.scripting.executeScript({
      target: {tabId: tab.id},
      func: () => ({
        url: location.href,
        title: document.title,
        headings: Array.from(document.querySelectorAll("h1,h2,h3"))
          .slice(0, 20)
          .map((node) => (node.innerText || "").trim().slice(0, 180)),
        form_count: document.forms.length
      })
    });
    const page = injected && injected[0] ? injected[0].result : null;
    if (!page) throw new Error("No page summary was returned.");
    const response = await vibesec("/api/extension/attach", {
      page,
      tab_id: tab.id,
      window_id: tab.windowId
    });
    resultBox.textContent = JSON.stringify(response.page, null, 2);
    statusBox.textContent = "Attached and scoped: " + response.page.origin + ". Keep this panel open for JavaScript Lab.";
    startCommandPolling();
  } catch (error) {
    statusBox.textContent = "Could not attach: " + error.message;
  }
});

function startCommandPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(pollForCommand, 800);
  pollForCommand();
}

async function pollForCommand() {
  if (pollInFlight || !token()) return;
  pollInFlight = true;
  try {
    const response = await vibesec("/api/extension/command/next");
    const command = response.command;
    if (!command) return;
    statusBox.textContent = "Running user-approved JavaScript in the attached Chrome tab…";
    let finalUrl = "";
    let outcome;
    try {
      const tab = await chrome.tabs.get(command.tab_id);
      if (!tab || !tab.url || !/^https?:/.test(tab.url)) {
        throw new Error("The attached Chrome tab is no longer a normal web page.");
      }
      const currentOrigin = new URL(tab.url).origin;
      if (currentOrigin !== command.origin) {
        throw new Error("The attached tab changed origin. Re-attach it after adding the new origin to Scope Manager.");
      }
      const injected = await chrome.scripting.executeScript({
        target: {tabId: command.tab_id},
        world: "MAIN",
        args: [command.source],
        func: async (source) => {
          const normalize = (value) => {
            if (value === undefined) return {type: "undefined", value: null};
            if (value === null || ["string", "number", "boolean"].includes(typeof value)) {
              return {type: typeof value, value};
            }
            if (typeof value === "bigint") return {type: "bigint", value: String(value) + "n"};
            if (typeof Element !== "undefined" && value instanceof Element) {
              return {type: "element", value: {
                tagName: value.tagName,
                id: value.id || "",
                className: typeof value.className === "string" ? value.className.slice(0, 300) : "",
                text: (value.innerText || "").slice(0, 1200)
              }};
            }
            try {
              const serialized = JSON.stringify(value, (_key, item) => {
                if (typeof item === "bigint") return String(item) + "n";
                if (typeof Node !== "undefined" && item instanceof Node) {
                  return {nodeName: item.nodeName, text: (item.textContent || "").slice(0, 500)};
                }
                return item;
              });
              return {type: typeof value, value: serialized === undefined ? String(value).slice(0, 8000) : JSON.parse(serialized)};
            } catch (_) {
              return {type: typeof value, value: String(value).slice(0, 8000)};
            }
          };
          try {
            let value = (0, eval)(source);
            if (value && typeof value.then === "function") value = await value;
            return {ok: true, result: normalize(value)};
          } catch (error) {
            return {ok: false, error: String(error && (error.stack || error.message) || error).slice(0, 6000)};
          }
        }
      });
      outcome = injected && injected[0] ? injected[0].result : null;
      if (!outcome || typeof outcome.ok !== "boolean") throw new Error("Chrome did not return a valid execution result.");
      const after = await chrome.tabs.get(command.tab_id);
      finalUrl = after.url || tab.url;
      if (!finalUrl || new URL(finalUrl).origin !== command.origin) {
        throw new Error("The tab left the attached origin during execution. Its output was discarded.");
      }
    } catch (error) {
      outcome = {ok: false, error: error.message || String(error)};
      try {
        const tab = await chrome.tabs.get(command.tab_id);
        finalUrl = tab.url || "";
      } catch (_) {
        finalUrl = "https://scope-check.invalid/";
      }
    }

    await vibesec("/api/extension/command/result", {
      id: command.id,
      tab_id: command.tab_id,
      url: finalUrl,
      ok: outcome.ok === true,
      result: outcome.result,
      error: outcome.error || ""
    });
    resultBox.textContent = JSON.stringify(outcome, null, 2);
    statusBox.textContent = outcome.ok ? "JavaScript completed in the attached Chrome tab." : "JavaScript failed: " + (outcome.error || "Unknown error");
  } catch (error) {
    statusBox.textContent = "VibeSec connection issue: " + error.message;
  } finally {
    pollInFlight = false;
  }
}
