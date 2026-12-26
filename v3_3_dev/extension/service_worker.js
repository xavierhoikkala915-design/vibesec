chrome.action.onClicked.addListener(async (tab) => {
  if (!chrome.sidePanel || !chrome.sidePanel.open || !tab || tab.windowId === undefined) {
    console.warn("VibeSec side panel is unavailable in this Chrome version.");
    return;
  }
  try {
    await chrome.sidePanel.open({windowId: tab.windowId});
  } catch (error) {
    console.warn("VibeSec side panel could not open:", error);
  }
});
