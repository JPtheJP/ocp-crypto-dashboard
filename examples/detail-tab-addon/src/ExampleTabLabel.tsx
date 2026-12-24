/**
 * Tab title: the core plugin hands over its own TabLabel component, so
 * the count badge and spinner match the built-in tabs.
 */

import React from 'react';
import { useExampleState } from './store';

interface TabLabelProps {
  text: string;
  count: number | null;
  countLabel: string;
  busy?: boolean;
}

const ExampleTabLabel: React.FC<{
  name: string;
  TabLabel: React.ComponentType<TabLabelProps>;
}> = ({ name, TabLabel }) => {
  const { loading, items } = useExampleState();
  return (
    <TabLabel
      text={name}
      count={items ? items.length : null}
      countLabel="items"
      busy={loading}
    />
  );
};

export default ExampleTabLabel;
