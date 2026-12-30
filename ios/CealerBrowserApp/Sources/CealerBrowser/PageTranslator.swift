import CealerCore
import Foundation
import WebKit

/// Handles CSP-free, zero-key webpage translation inside WKWebView by bridging
/// DOM text batches over `WKScriptMessageHandlerWithReply` to Go's Sticky GFE
/// translate engine.
enum PageTranslator {
    static let handlerName = "cealerTranslate"

    static let supportedTargetLanguages: [(code: String, label: String)] = [
        ("zh-CN", "简体中文"),
        ("zh-TW", "繁體中文"),
        ("en", "English"),
        ("ja", "日本語"),
        ("ko", "한국어"),
    ]

    static let bootstrapScriptSource: String = #"""
    (() => {
      if (window.__cealerTranslator) return;

      const SKIP_TAGS = new Set([
        'SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'SVG', 'MATH',
        'CODE', 'PRE', 'KBD', 'SAMP', 'VAR', 'TEXTAREA', 'INPUT',
        'SELECT', 'OPTION', 'CANVAS', 'VIDEO', 'AUDIO', 'IFRAME'
      ]);

      const origMap = new WeakMap();
      const translatedNodes = new Set();
      let active = false;
      let currentTarget = 'zh-CN';
      let runId = 0;
      let observer = null;
      let debounceTimer = null;
      let isTranslatingPass = false;

      function isSkippedElement(el) {
        if (!el || el.nodeType !== 1) return false;
        let cur = el;
        while (cur && cur.nodeType === 1) {
          if (SKIP_TAGS.has(cur.tagName)) return true;
          const tr = cur.getAttribute('translate');
          if (tr && tr.toLowerCase() === 'no') return true;
          if (cur.classList && cur.classList.contains('notranslate')) return true;
          if (cur.isContentEditable) return true;
          cur = cur.parentElement;
        }
        return false;
      }

      function hasTranslatableLetters(str) {
        return /[A-Za-z\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\u0400-\u04ff\u00c0-\u024f]/.test(str);
      }

      function collectNodes() {
        const root = document.body;
        if (!root) return [];
        const nodes = [];
        const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
        let node;
        while ((node = walker.nextNode())) {
          if (translatedNodes.has(node)) continue;
          const parent = node.parentElement;
          if (!parent || isSkippedElement(parent)) continue;
          const val = node.nodeValue || '';
          const trimmed = val.trim();
          if (trimmed.length < 2 || trimmed.length > 1500) continue;
          if (/^(https?:\/\/|www\.)\S+$/i.test(trimmed)) continue;
          if (!hasTranslatableLetters(trimmed)) continue;
          nodes.push(node);
        }
        return nodes;
      }

      function shouldAutoTranslate(targetLang) {
        const sample = (document.body ? (document.body.innerText || '') : '').slice(0, 2400);
        const docLang = (document.documentElement.getAttribute('lang') || '').toLowerCase();
        const cjkCount = (sample.match(/[\u4e00-\u9fff]/g) || []).length;
        const jpKanaCount = (sample.match(/[\u3040-\u30ff]/g) || []).length;
        const koCount = (sample.match(/[\uac00-\ud7af]/g) || []).length;
        const latinCount = (sample.match(/[A-Za-z]/g) || []).length;

        if (targetLang.startsWith('zh')) {
          const otherCount = latinCount + jpKanaCount + koCount;
          if (docLang.startsWith('zh') && cjkCount >= 20 && otherCount < cjkCount) return false;
          if (cjkCount >= 40 && cjkCount > otherCount * 0.65) return false;
          return (cjkCount + otherCount) >= 12;
        }
        if (targetLang === 'en') {
          if (docLang.startsWith('en') && latinCount > (cjkCount + jpKanaCount + koCount) * 2) return false;
          return (cjkCount + jpKanaCount + koCount + latinCount) >= 12;
        }
        if (targetLang === 'ja') {
          if (docLang.startsWith('ja') && jpKanaCount >= 15) return false;
          return true;
        }
        return !docLang.startsWith(targetLang.toLowerCase());
      }

      async function translatePass(myRunId) {
        if (!active || isTranslatingPass || myRunId !== runId) return 0;
        if (!window.webkit || !window.webkit.messageHandlers || !window.webkit.messageHandlers.cealerTranslate) {
          return 0;
        }
        isTranslatingPass = true;
        let totalChanged = 0;
        try {
          const nodes = collectNodes();
          if (nodes.length === 0) return 0;

          const MAX_ITEMS = 16;
          const MAX_CHARS = 1200;
          for (let i = 0; i < nodes.length; ) {
            if (!active || myRunId !== runId) break;
            const batchNodes = [];
            const batchTexts = [];
            let charSum = 0;
            while (i < nodes.length && batchNodes.length < MAX_ITEMS) {
              const n = nodes[i];
              const raw = n.nodeValue || '';
              const m = raw.match(/^(\s*)([\s\S]*?)(\s*)$/);
              const core = m ? m[2] : raw.trim();
              if (batchNodes.length > 0 && charSum + core.length > MAX_CHARS) break;
              batchNodes.push({ node: n, lead: m ? m[1] : '', tail: m ? m[3] : '', raw });
              batchTexts.push(core);
              charSum += core.length;
              i++;
            }
            if (batchTexts.length === 0) continue;

            const resp = await window.webkit.messageHandlers.cealerTranslate.postMessage({
              texts: batchTexts,
              targetLang: currentTarget
            });
            if (!active || myRunId !== runId) break;
            if (!resp || !resp.ok || !Array.isArray(resp.translations)) continue;

            for (let k = 0; k < batchNodes.length; k++) {
              const item = batchNodes[k];
              const tr = resp.translations[k];
              if (typeof tr === 'string' && tr.length > 0) {
                if (!origMap.has(item.node)) {
                  origMap.set(item.node, item.raw);
                }
                item.node.nodeValue = item.lead + tr + item.tail;
                translatedNodes.add(item.node);
                totalChanged++;
              }
            }
          }
        } finally {
          isTranslatingPass = false;
        }
        return totalChanged;
      }

      function startObserver(myRunId) {
        if (observer) observer.disconnect();
        if (!document.body) return;
        observer = new MutationObserver(() => {
          if (!active || myRunId !== runId) return;
          if (debounceTimer) clearTimeout(debounceTimer);
          debounceTimer = setTimeout(() => {
            if (active && myRunId === runId) {
              translatePass(myRunId);
            }
          }, 480);
        });
        observer.observe(document.body, { childList: true, subtree: true });
      }

      function restoreOriginal() {
        active = false;
        runId++;
        if (debounceTimer) {
          clearTimeout(debounceTimer);
          debounceTimer = null;
        }
        if (observer) {
          observer.disconnect();
          observer = null;
        }
        for (const node of translatedNodes) {
          if (origMap.has(node)) {
            node.nodeValue = origMap.get(node);
          }
        }
        translatedNodes.clear();
        return { translated: false, restored: true };
      }

      async function translatePage(targetLang, isAuto) {
        currentTarget = targetLang || 'zh-CN';
        if (isAuto && !shouldAutoTranslate(currentTarget)) {
          return { translated: false, skipped: true };
        }
        active = true;
        const myRunId = ++runId;
        startObserver(myRunId);
        const count = await translatePass(myRunId);
        return { translated: active && myRunId === runId, count };
      }

      function getState() {
        return { translated: active, targetLang: currentTarget };
      }

      window.__cealerTranslator = {
        translatePage,
        restoreOriginal,
        getState
      };
    })();
    """#
}

final class WeakTranslateMessageHandler: NSObject, WKScriptMessageHandlerWithReply {
    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) async -> (Any?, String?) {
        guard let dict = message.body as? [String: Any],
              let texts = dict["texts"] as? [String]
        else {
            return (["ok": false, "error": "invalid payload"], nil)
        }
        let targetLang = (dict["targetLang"] as? String) ?? "zh-CN"

        let result = await Task.detached(priority: .userInitiated) {
            CoreBridge.translateBatch(texts: texts, targetLang: targetLang)
        }.value

        var out: [String: Any] = ["ok": result.ok]
        if let translations = result.translations {
            out["translations"] = translations
        }
        if let detected = result.detectedLang {
            out["detected_lang"] = detected
        }
        if let err = result.error {
            out["error"] = err
        }
        return (out, nil)
    }
}
