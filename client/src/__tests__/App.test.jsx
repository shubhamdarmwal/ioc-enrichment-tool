import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from '../App.jsx';
import { stubFetch, eicarResult } from './fakeApi.js';

const detectOk = (body) => ({ valid: true, original: body.ioc, type: 'md5', value: body.ioc, defanged: body.ioc, notes: [], reservedRange: null, sources: [] });

describe('App: single lookup', () => {
  it('looks up an IOC and shows the verdict card', async () => {
    const fake = stubFetch({ 'POST /api/detect': detectOk, 'POST /api/lookup': () => eicarResult() });
    render(<App />);
    await userEvent.type(screen.getByRole('textbox'), '44d88612fea8a8f36de82e1278abb02f');
    await userEvent.click(screen.getByRole('button', { name: 'Look up' }));

    expect(await screen.findByRole('article', { name: 'Lookup result' })).toBeInTheDocument();
    expect(screen.getByRole('article', { name: 'Lookup result' })).toHaveTextContent('68/100');
    const lookupCalls = fake.mock.calls.filter(([url]) => url === '/api/lookup');
    expect(JSON.parse(lookupCalls[0][1].body)).toEqual({ ioc: '44d88612fea8a8f36de82e1278abb02f' });
  });

  it('shows that it is working until the answer arrives', async () => {
    let answer;
    stubFetch({ 'POST /api/detect': detectOk, 'POST /api/lookup': () => new Promise((resolve) => (answer = resolve)) });
    render(<App />);
    await userEvent.type(screen.getByRole('textbox'), '8.8.8.8');
    await userEvent.click(screen.getByRole('button', { name: 'Look up' }));
    expect(screen.getByRole('status')).toHaveTextContent('Asking the sources…');
    answer(eicarResult());
    expect(await screen.findByRole('article', { name: 'Lookup result' })).toBeInTheDocument();
    expect(screen.queryByText('Asking the sources…')).toBeNull();
  });

  it("shows the server's error message", async () => {
    stubFetch({
      'POST /api/detect': detectOk,
      'POST /api/lookup': () => [429, { error: { code: 'RATE_LIMITED', message: 'Too many requests. Try again in 20 seconds.', retryAfterSec: 20 } }],
    });
    render(<App />);
    await userEvent.type(screen.getByRole('textbox'), '8.8.8.8');
    await userEvent.click(screen.getByRole('button', { name: 'Look up' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Too many requests. Try again in 20 seconds.');
  });
});
