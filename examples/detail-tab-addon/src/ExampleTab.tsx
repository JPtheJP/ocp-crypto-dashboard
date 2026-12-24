/** Tab body: shows what the add-on's own backend returned. */

import React from 'react';
import { load, useExampleState } from './store';

const ExampleTab: React.FC = () => {
  const { loading, items, error } = useExampleState();
  return (
    <div data-test="crypto-dashboard-example-tab">
      <h2>Example add-on</h2>
      <p>
        This tab is contributed by the console plugin{' '}
        <code>crypto-dashboard-example</code> through the{' '}
        <code>crypto-dashboard.detail-tab</code> extension type. Its data
        comes from the add-on&apos;s own Service, through the console
        plugin proxy.
      </p>
      {error && <p role="alert">Backend request failed: {error}</p>}
      {items && (
        <ul>
          {items.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      )}
      <button type="button" onClick={load} disabled={loading}>
        {loading ? 'Loading…' : 'Reload'}
      </button>
    </div>
  );
};

export default ExampleTab;
