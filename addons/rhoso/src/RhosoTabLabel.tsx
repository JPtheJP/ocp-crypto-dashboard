/**
 * Title of the RHOSO tab: the number of probed ports and a spinner while
 * the scan runs, drawn with the core dashboard's own TabLabel.
 */

import React from 'react';
import { useRhoso } from './rhosoStore';

interface TabLabelProps {
  text: string;
  count: number | null;
  countLabel: string;
  busy?: boolean;
}

const RhosoTabLabel: React.FC<{
  name: string;
  TabLabel: React.ComponentType<TabLabelProps>;
}> = ({ name, TabLabel }) => {
  const { data, present, scanning } = useRhoso();
  const results = present ? data?.scan?.results : undefined;
  return (
    <TabLabel
      text={name}
      count={results ? results.length : null}
      countLabel="ports probed"
      busy={scanning}
    />
  );
};

export default RhosoTabLabel;
