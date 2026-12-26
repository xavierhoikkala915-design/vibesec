const tokenInput = document.getElementById("token");
const statusBox = document.getElementById("status");
const resultBox = document.getElementById("result");

chrome.storage.local.get(["vibesecToken"], (data) => {
  tokenInput.value = data.vibesecToken || "";
  statusBox.textContent = data.vibesecToken ? "Pairing token saved locally." : "Not paired.";
});

document.getElementById("save").addEventListener("click", () => {
  const token = tokenInput.value.trim();
  if (token.length < 32) {
    statusBox.textContent = "That token looks incomplete.";
    return;
  }
  chrome.storage.local.set({vibesecToken: token}, () => {
    statusBox.textContent = "Pairing token saved in this browser profile.";
  });
});

document.getElementById("inspect").addEventListener("click", async () => {
  const token = tokenInput.value.trim();
  if (!token) {
    statusBox.textContent = "Pair VibeSec first.";
    return;
  }
  statusBox.textContent = "Reading the active tab after your extension click…";
  try {
    const tabs = await chrome.tabs.query({active: true, currentWindow: true});
    const tab = tabs && tabs[0];
    if (!tab || !tab.id || !tab.url || !/^https?:/.test(tab.url)) {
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
    const response = await fetch("http://127.0.0.1:8890/api/extension/attach", {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-VibeSec-Token": token},
      body: JSON.stringify({page})
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error || ("HTTP " + response.status));
    resultBox.textContent = JSON.stringify(body.page, null, 2);
    statusBox.textContent = "Attached to VibeSec. Scope verified.";
  } catch (error) {
    statusBox.textContent = "Could not attach: " + error.message;
  }
});
