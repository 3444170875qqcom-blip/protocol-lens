/**
 * ProtocolLens v0.5.1 — Cross-browser Background Script (Chrome/Edge MV3 + Firefox AMO)
 * Zero outbound network requests.
 */

const MENU_ID = 'protocollens-decode-selection';

function registerContextMenu() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_ID,
      title: 'ProtocolLens: Decode JWT / Protobuf Hex',
      contexts: ['selection'],
    });
  });
}

if (chrome?.sidePanel?.setPanelBehavior) {
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(console.error);
}

if (chrome?.action?.onClicked) {
  chrome.action.onClicked.addListener((tab) => {
    if (globalThis.browser?.sidebarAction?.toggle) {
      globalThis.browser.sidebarAction.toggle();
      return;
    }
    if (chrome?.sidePanel?.open && Number.isInteger(tab?.windowId)) {
      chrome.sidePanel.open({ windowId: tab.windowId }).catch(console.error);
    }
  });
}

chrome.runtime.onInstalled.addListener(() => {
  registerContextMenu();
  chrome.storage.local.remove('pendingDecode').catch(console.error);
});

if (chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    registerContextMenu();
  });
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const windowId = tab?.windowId;
  if (info.menuItemId !== MENU_ID || !info.selectionText?.trim() || !Number.isInteger(windowId) || windowId < 0) return;
  const ts = Date.now();
  try {
    if (globalThis.browser?.sidebarAction?.open) await browser.sidebarAction.open();
    else await chrome.sidePanel.open({ windowId });
    const key = `pendingDecode:${windowId}:${crypto.randomUUID()}`;
    const remaining = ts + 60000 - Date.now();
    if (remaining <= 0) return;
    await chrome.storage.session.set({ [key]: { text: info.selectionText.trim(), windowId, ts } });
    setTimeout(() => chrome.storage.session.remove(key).catch(console.error), remaining);
    await chrome.runtime.sendMessage({ type: 'PROTOCOLLENS_DECODE', windowId, key });
  } catch (error) {
    console.error('ProtocolLens selection handoff failed:', error.message);
  }
});
