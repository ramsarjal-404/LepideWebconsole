import { render, screen } from '@testing-library/react';
import { App } from './App';

describe('App shell', () => {
  it('renders inside the design-system providers', () => {
    render(<App />);
    expect(screen.getByText('Lepide Data Security Platform')).toBeInTheDocument();
  });
});
