import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import vm from 'node:vm';

describe('v1.8.9 Wave-9 Cache.add/addAll, iframe srcdoc, new Audio(url), CSSStyleSheet.addRule & replaceChildren/ShadowRoot', () => {
  it('cloaks Cache.add/addAll, iframe.srcdoc, Audio, CSSStyleSheet.addRule, Element.replaceChildren, and DocumentFragment methods as [native code]', () => {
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
      append() {}
      prepend() {}
      replaceChildren() {}
      replaceWith() {}
      before() {}
      after() {}
    }

    class MockIFrame extends StubBase {
      _srcdoc = '';
      get srcdoc() {
        return this._srcdoc;
      }
      set srcdoc(v: string) {
        this._srcdoc = v;
      }
    }

    class MockCache {
      added: unknown[] = [];
      add(req: unknown) {
        this.added.push(req);
        return Promise.resolve();
      }
      addAll(reqs: Iterable<unknown>) {
        this.added.push(...Array.from(reqs));
        return Promise.resolve();
      }
    }

    class MockAudio {
      src: string;
      constructor(url = '') {
        this.src = url;
      }
    }

    class MockCSSStyleSheet {
      rules: string[] = [];
      insertRule(r: string) {
        this.rules.push(r);
        return 0;
      }
      addRule(sel: string, st: string) {
        this.rules.push(`${sel}{${st}}`);
        return 0;
      }
    }

    const fakeDoc = {
      documentElement: { getAttribute: () => 's|c|n|zh_TW', removeAttribute: () => {} },
      body: { textContent: '', children: [] },
      baseURI: 'https://app.example/music',
      hidden: false,
      visibilityState: 'visible',
      addEventListener: () => {}
    };

    const sandbox: Record<string, unknown> = {
      URL,
      DOMException: globalThis.DOMException,
      EventTarget: StubBase,
      Node: StubBase,
      Element: StubBase,
      DocumentFragment: class extends StubBase {},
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
      HTMLIFrameElement: MockIFrame,
      HTMLDocument: StubBase,
      Document: class extends StubBase {
        write() {}
        writeln() {}
      },
      Cache: MockCache,
      Audio: MockAudio,
      CSSStyleSheet: MockCSSStyleSheet,
      CustomEvent: class CustomEvent {
        type: string;
        detail: unknown;
        constructor(type: string, init?: { detail?: unknown }) {
          this.type = type;
          this.detail = init?.detail;
        }
      },
      location: { href: 'https://app.example/music', hostname: 'app.example', port: '', protocol: 'https:' },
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
    expect(toStr('Cache.prototype.add')).toContain('[native code]');
    expect(toStr('Cache.prototype.addAll')).toContain('[native code]');
    expect(toStr('Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, "srcdoc").set')).toContain('[native code]');
    expect(toStr('window.Audio')).toContain('[native code]');
    expect(toStr('CSSStyleSheet.prototype.addRule')).toContain('[native code]');
    expect(toStr('Element.prototype.replaceChildren')).toContain('[native code]');
    expect(toStr('DocumentFragment.prototype.append')).toContain('[native code]');
    expect(toStr('DocumentFragment.prototype.replaceChildren')).toContain('[native code]');

    // Verify ES6 `class extends Audio` still works cleanly!
    const subOk = vm.runInContext(
      `class CustomAudio extends Audio { tag() { return 'ok'; } } const ca = new CustomAudio('/track.mp3'); ca instanceof Audio && ca.tag() === 'ok'`,
      ctx
    );
    expect(subOk).toBe(true);
  });
});
