import { describe, expect, it } from 'vitest';
import { SIGNAL_WEIGHTS } from '../src/shared/constants';
import { isSensitiveFieldMetadata } from '../src/detection/skimmer';

describe('v1.8.3 Wave-3 32-Website Bug-Hunt & Hardening Suite', () => {
  it('keeps passive observational signals (TOKEN_EXFIL, BLOB_OR_SCRIPT_DOWNLOAD) below WARN threshold to prevent cascading false blocks', () => {
    expect(SIGNAL_WEIGHTS.TOKEN_EXFIL).toBeLessThan(20);
    expect(SIGNAL_WEIGHTS.BLOB_OR_SCRIPT_DOWNLOAD).toBeLessThan(20);
  });

  it('protects <textarea> SSH private keys & Web3 seed phrases while sparing ordinary server notes & comments', () => {
    const baseTextarea = {
      type: 'textarea',
      autocomplete: '',
      name: '',
      id: '',
      placeholder: '',
      ariaLabel: ''
    };

    expect(isSensitiveFieldMetadata({ ...baseTextarea, name: 'ssh_private_key' })).toBe(true);
    expect(isSensitiveFieldMetadata({ ...baseTextarea, name: 'seed_phrase', placeholder: '輸入 12 個助記詞' })).toBe(true);
    expect(isSensitiveFieldMetadata({ ...baseTextarea, id: 'recovery_phrase' })).toBe(true);
    expect(isSensitiveFieldMetadata({ ...baseTextarea, name: 'api_secret_key' })).toBe(true);

    expect(isSensitiveFieldMetadata({ ...baseTextarea, name: 'server_notes', placeholder: '伺服器備註' })).toBe(false);
    expect(isSensitiveFieldMetadata({ ...baseTextarea, name: 'comment_body', placeholder: '留言內容' })).toBe(false);
    expect(isSensitiveFieldMetadata({ ...baseTextarea, name: 'delivery_address', placeholder: '外送地址' })).toBe(false);
  });
});
