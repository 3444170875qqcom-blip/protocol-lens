/**
 * ProtocolLens v0.5.0 — Cross-browser Background Script (Chrome/Edge MV3 + Firefox AMO)
 * Zero outbound network requests.
 */

const MENU_ID = 'protocollens-decode-selection';

function registerContextMenu() {
  try {
    chrome.contextMenus.removeAll(() => {
      chrome.contextMenus.create({
        id: MENU_ID,
        title: 'ProtocolLens: Decode JWT / Protobuf Hex "%s"',
        contexts: ['selection'],
      });
    });
  } catch {
    // Ignore if contextMenus is unavailable in restricted contexts
  }
}

if (chrome?.sidePanel?.setPanelBehavior) {
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
}

if (chrome?.action?.onClicked) {
  chrome.action.onClicked.addListener((tab) => {
    if (globalThis.browser?.sidebarAction?.toggle) {
      globalThis.browser.sidebarAction.toggle();
      return;
    }
    if (chrome?.sidePanel?.open && tab?.windowId) {
      chrome.sidePanel.open({ windowId: tab.windowId }).catch(() => {});
    }
  });
}

chrome.runtime.onInstalled.addListener(() => {
  registerContextMenu();
});

if (chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    registerContextMenu();
  });
}

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId !== MENU_ID || !info.selectionText) return;
  const selection = info.selectionText.trim();
  const payload = {
    text: selection,
    ts: Date.now(),
  };

  chrome.storage.local.set({ pendingDecode: payload }, () => {
    if (globalThis.browser?.sidebarAction?.open) {
      globalThis.browser.sidebarAction.open().catch?.(() => {});
    } else if (chrome?.sidePanel?.open && tab?.windowId) {
      chrome.sidePanel.open({ windowId: tab.windowId }).catch(() => {});
    }
    chrome.runtime.sendMessage({ type: 'PROTOCOLLENS_DECODE', payload }).catch(() => {});
  });
});
