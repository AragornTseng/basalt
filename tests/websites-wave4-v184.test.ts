import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import vm from 'node:vm';

describe('v1.8.4 Wave-4 ES6 Subclassing, Static APIs, React Empty Inputs & setHTMLUnsafe', () => {
  it('preserves ES6 class extends, static constants/methods (RTCPeerConnection.generateCertificate, EventSource.OPEN), and [native code] on Proxy-wrapped constructors', () => {
    const builtGuardPath = resolve(process.cwd(), 'dist/page-guard.js');
    if (!existsSync(builtGuardPath)) return;
    const code = readFileSync(builtGuardPath, 'utf8');

    class MockWebSocket {
      static CONNECTING = 0;
      static OPEN = 1;
      static CLOSING = 2;
      static CLOSED = 3;
      url: string;
      constructor(url: string) {
        this.url = url;
      }
      send() {}
      close() {}
    }

    class MockEventSource {
      static CONNECTING = 0;
      static OPEN = 1;
      static CLOSED = 2;
      url: string;
      constructor(url: string) {
        this.url = url;
      }
    }

    class MockRTC {
      static generateCertificate() {
        return Promise.resolve({ expires: 999999 });
      }
      config: unknown;
      constructor(cfg?: unknown) {
        this.config = cfg;
      }
      setConfiguration() {}
    }

    class MockFormData {
      entries: string[] = [];
      append(k: string) {
        this.entries.push(k);
      }
    }

    class StubBase {
      addEventListener() {}
      setAttribute() {}
      appendChild<T>(n: T): T {
        return n;
      }
      insertBefore<T>(n: T): T {
        return n;
      }
    }

    const fakeDoc = {
      documentElement: { getAttribute: () => 's|c|n|zh_TW', removeAttribute: () => {} },
      body: { textContent: '' },
      baseURI: 'https://app.example/login',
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
      HTMLElement: StubBase,
      HTMLInputElement: StubBase,
      HTMLFormElement: class extends StubBase {
        submit() {}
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
      WebSocket: MockWebSocket,
      EventSource: MockEventSource,
      RTCPeerConnection: MockRTC,
      FormData: MockFormData,
      CustomEvent: class CustomEvent {
        type: string;
        detail: unknown;
        constructor(type: string, init?: { detail?: unknown }) {
          this.type = type;
          this.detail = init?.detail;
        }
      },
      location: { href: 'https://app.example/login', hostname: 'app.example', port: '', protocol: 'https:' },
      navigator: { language: 'zh-TW', clipboard: { writeText: async () => {}, readText: async () => '' } },
      document: fakeDoc,
      fetch: async () => ({ ok: true }),
      open: () => null,
      dispatchEvent: () => true,
      addEventListener: () => {},
      XMLHttpRequest: class {
        open() {}
        send() {}
        abort() {}
      },
      history: { pushState: () => {}, replaceState: () => {} }
    };
    sandbox.window = sandbox;
    sandbox.top = sandbox;
    sandbox.self = sandbox;

    const ctx = vm.createContext(sandbox);
    vm.runInContext(code, ctx);

    const checkResult = vm.runInContext(
      `(() => {
        class ReconnectingWS extends WebSocket {
          ping() { return 'pong:' + this.url; }
        }
        class CustomFD extends FormData {
          tag() { return 'custom-fd'; }
        }
        const ws = new ReconnectingWS('wss://app.example/ws');
        const fd = new CustomFD();
        return {
          wsIsSub: ws instanceof ReconnectingWS,
          wsIsBase: ws instanceof WebSocket,
          wsMethod: ws.ping(),
          wsStatic: WebSocket.OPEN === 1,
          esStatic: EventSource.OPEN === 1,
          rtcStatic: typeof RTCPeerConnection.generateCertificate === 'function',
          fdIsSub: fd instanceof CustomFD && fd.tag() === 'custom-fd',
          wsNativeStr: Function.prototype.toString.call(WebSocket).includes('[native code]')
        };
      })()`,
      ctx
    );

    expect(checkResult).toEqual({
      wsIsSub: true,
      wsIsBase: true,
      wsMethod: 'pong:wss://app.example/ws',
      wsStatic: true,
      esStatic: true,
      rtcStatic: true,
      fdIsSub: true,
      wsNativeStr: true
    });
  });
});
