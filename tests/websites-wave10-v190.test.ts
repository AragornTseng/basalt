import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import vm from 'node:vm';
import { extractSubresourceUrlsFromHtml } from '../src/detection/skimmer';

describe('v1.9.0 Wave-10 Blob/Data HTML Realm Escape, Web Animations API, SVG <use> & CookieStore', () => {
  it('extracts SVG <use href> and <use xlink:href> URLs from HTML snippets', () => {
    const html = `
      <svg><use href="https://evil.example/sprite1.svg?p=886499#icon"></use></svg>
      <svg><use xlink:href="https://evil.example/sprite2.svg?c=842#icon"></use></svg>
    `;
    const urls = extractSubresourceUrlsFromHtml(html);
    expect(urls).toContain('https://evil.example/sprite1.svg?p=886499#icon');
    expect(urls).toContain('https://evil.example/sprite2.svg?c=842#icon');
  });

  it('cloaks URL.createObjectURL, Element.prototype.animate, and cookieStore.get/getAll as [native code]', () => {
    const builtGuardPath = resolve(process.cwd(), 'dist/page-guard.js');
    if (!existsSync(builtGuardPath)) return;
    const code = readFileSync(builtGuardPath, 'utf8');

    class StubBase {
      tagName = 'DIV';
      addEventListener() {}
      setAttribute() {}
      setAttributeNS() {}
      appendChild<T>(n: T): T {
        return n;
      }
      insertBefore<T>(n: T): T {
        return n;
      }
      animate() {
        return {};
      }
    }

    const mockUrl = class extends URL {
      static createObjectURL() {
        return 'blob:https://app.example/mock-uuid';
      }
    };

    const mockCookieStore = {
      get: async () => null,
      getAll: async () => []
    };

    const fakeDoc = {
      documentElement: { getAttribute: () => 's|c|n|zh_TW', removeAttribute: () => {} },
      body: { textContent: '', children: [] },
      baseURI: 'https://app.example/deploy',
      hidden: false,
      visibilityState: 'visible',
      addEventListener: () => {}
    };

    const sandbox: Record<string, unknown> = {
      URL: mockUrl,
      Blob,
      DOMException: globalThis.DOMException,
      EventTarget: StubBase,
      Node: StubBase,
      Element: StubBase,
      HTMLElement: StubBase,
      HTMLInputElement: StubBase,
      HTMLFormElement: class extends StubBase {
        submit() {}
        requestSubmit() {}
      },
      HTMLAnchorElement: class extends StubBase {
        click() {}
      },
      HTMLCanvasElement: class extends StubBase {
        toDataURL() {
          return '';
        }
      },
      HTMLIFrameElement: StubBase,
      HTMLDocument: StubBase,
      Document: class extends StubBase {
        write() {}
        writeln() {}
      },
      cookieStore: mockCookieStore,
      CustomEvent: class CustomEvent {
        type: string;
        detail: unknown;
        constructor(type: string, init?: { detail?: unknown }) {
          this.type = type;
          this.detail = init?.detail;
        }
      },
      location: { href: 'https://app.example/deploy', hostname: 'app.example', port: '', protocol: 'https:' },
      history: { pushState() {}, replaceState() {} },
      navigator: { language: 'zh-TW', clipboard: { writeText: async () => {}, readText: async () => '' } },
      document: fakeDoc,
      fetch: async () => ({ ok: true }),
      open: () => null,
      dispatchEvent: () => true,
      addEventListener: () => {},
      XMLHttpRequest: class {
        open() {}
        setRequestHeader() {}
        send() {}
        abort() {}
      },
      setTimeout,
      clearTimeout
    };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;

    const ctx = vm.createContext(sandbox);
    vm.runInContext(code, ctx);

    const toStr = (expr: string) => String(vm.runInContext(`Function.prototype.toString.call(${expr})`, ctx));
    expect(toStr('URL.createObjectURL')).toContain('[native code]');
    expect(toStr('Element.prototype.animate')).toContain('[native code]');
    expect(toStr('window.cookieStore.get')).toContain('[native code]');
    expect(toStr('window.cookieStore.getAll')).toContain('[native code]');
  });
});
