import { describe, expect, it } from 'vitest';
import { extractSubresourceUrlsFromHtml } from '../src/detection/skimmer';

describe('Wave 11 (v1.9.1) — HTML <input type="image" src> & parser extraction', () => {
  it('extracts cross-site src URL from <input type="image" src="..."> HTML snippets', () => {
    const html = '<form><input type="image" src="https://evil.example/collect?id=A123456789" alt="Go"></form>';
    const urls = extractSubresourceUrlsFromHtml(html);
    expect(urls).toContain('https://evil.example/collect?id=A123456789');
  });

  it('ignores normal text inputs without src attributes', () => {
    const html = '<input type="text" name="username" value="alice" placeholder="統一編號">';
    const urls = extractSubresourceUrlsFromHtml(html);
    expect(urls).toHaveLength(0);
  });
});
