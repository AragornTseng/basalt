import { describe, expect, it } from 'vitest';
import { getRegistrableDomain, isDomainInList, isSameSite } from '../src/shared/domain';

describe('domain utilities', () => {
  it('extracts eTLD+1 for standard and Taiwan multi-part TLDs', () => {
    expect(getRegistrableDomain('https://www.example.com/path')).toBe('example.com');
    expect(getRegistrableDomain('https://pay.ecpay.com.tw/checkout')).toBe('ecpay.com.tw');
    expect(getRegistrableDomain('https://sub.gov.tw/news')).toBe('sub.gov.tw');
    expect(getRegistrableDomain('http://localhost:4173/test')).toBe('localhost');
  });

  it('matches same-site and allowlists accurately', () => {
    expect(isSameSite('https://shop.example.com.tw', 'https://api.example.com.tw/v1')).toBe(true);
    expect(isSameSite('https://shop.example.com.tw', 'https://evil-collector.xyz/steal')).toBe(false);
    expect(isDomainInList('https://checkout.stripe.com/pay', ['stripe.com'])).toBe(true);
    expect(isDomainInList('https://evil-stripe.com/pay', ['stripe.com'])).toBe(false);
  });
});
