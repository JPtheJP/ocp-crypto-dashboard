/**
 * Title of the service-level tab: the number of OpenStack components
 * seen by the scan, and a spinner while it runs.
 */

import React from 'react';
import { useRhoso } from './rhosoStore';
import { rollupByComponent } from './utils/rhoso';

interface TabLabelProps {
  text: string;
  count: number | null;
  countLabel: string;
  busy?: boolean;
}

const RhosoServicesTabLabel: React.FC<{
  name: string;
  TabLabel: React.ComponentType<TabLabelProps>;
}> = ({ name, TabLabel }) => {
  const { data, present, scanning, inspecting } = useRhoso();
  const components = present ? rollupByComponent(data?.scan?.results ?? []).length : 0;
  return (
    <TabLabel
      text={name}
      count={components > 0 ? components : null}
      countLabel="components"
      busy={scanning || inspecting}
    />
  );
};

export default RhosoServicesTabLabel;
