import { describe, it, expect } from 'vitest';
import { render } from '@testing-library/svelte';
import AmountStep from './steps/AmountStep.svelte';

const base = {
  amount: '2',
  balance: '10',
  symbol: 'ETH',
  onchange: () => {},
  onmax: () => {},
  onback: () => {},
  oncontinue: () => {},
};

describe('AmountStep opt-in fiat equivalent', () => {
  it('hides the fiat line when no amount fiat is supplied', () => {
    const { queryByTestId } = render(AmountStep, { props: base });
    expect(queryByTestId('amount-fiat')).toBeNull();
  });

  it('shows ≈ $, provenance and stale marker when supplied', () => {
    const { getByTestId } = render(AmountStep, {
      props: {
        ...base,
        amountFiat: 6400,
        fiatCurrency: 'usd',
        fiatProvenance: 'CoinGecko · 2 min ago',
        fiatStale: true,
      },
    });
    expect(getByTestId('amount-fiat').textContent).toContain('≈ $6,400.00');
    expect(getByTestId('amount-fiat-provenance').textContent).toContain('CoinGecko · 2 min ago');
    expect(getByTestId('amount-fiat-stale').textContent).toContain('Stale');
  });
});
