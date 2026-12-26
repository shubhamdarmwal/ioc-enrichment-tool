import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from '../App.jsx';
import { stubFetch, eicarResult } from './fakeApi.js';

const EICAR = '44d88612fea8a8f36de82e1278abb02f';
const routes = {
  'POST /api/detect': (body) => ({ valid: true, original: body.ioc, type: 'md5', value: body.ioc, defanged: body.ioc, notes: [], reservedRange: null, sources: [] }),
  'POST /api/lookup': () => eicarResult(),
};

describe('First screen', () => {
  it('shows the name and three examples, and asks no source by itself', () => {
    const fake = stubFetch(routes);
    render(<App />);
    expect(screen.getByRole('heading', { level: 1, name: 'IOCyou' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /EICAR/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /8\.8\.8\.8/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /example\.com/ })).toBeInTheDocument();
    expect(fake.mock.calls.some(([url]) => url === '/api/lookup')).toBe(false);
  });

  it('looks up a clicked example once, fills the box and hides the examples', async () => {
    const fake = stubFetch(routes);
    render(<App />);
    await userEvent.click(screen.getByRole('button', { name: /EICAR/ }));

    expect(await screen.findByRole('article', { name: 'Lookup result' })).toBeInTheDocument();
    expect(screen.getByRole('textbox')).toHaveValue(EICAR);
    expect(screen.queryByText('Try a safe example')).not.toBeInTheDocument();
    const lookups = fake.mock.calls.filter(([url]) => url === '/api/lookup');
    expect(lookups.map(([, options]) => JSON.parse(options.body))).toEqual([{ ioc: EICAR }]);
  });

  it('keeps the keyboard position on the page when the examples disappear', async () => {
    stubFetch(routes);
    render(<App />);
    screen.getByRole('button', { name: /EICAR/ }).focus();
    await userEvent.keyboard('{Enter}');
    expect(screen.getByRole('main')).toHaveFocus();
  });
});
