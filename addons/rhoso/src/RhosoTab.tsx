/**
 * Body of the "OpenStack (RHOSO) Cryptography" tab contributed to the
 * crypto-dashboard page.
 *
 * The tab itself is shown whenever the OpenStackControlPlane resource
 * type exists on the cluster (a console feature flag, see
 * console-extensions.json). Whether a control plane actually exists, and
 * whether this add-on may read it, is the backend's answer — so every
 * other case is explained here instead of leaving an empty panel.
 */

import React from 'react';
import { RhosoSection } from './components/RhosoSection';
import { RhosoUnavailable } from './components/RhosoUnavailable';
import { useRhoso } from './rhosoStore';

const RhosoTab: React.FC = () => {
  const rhoso = useRhoso();
  const { data, present, scanning, error, rescan } = rhoso;
  if (!present || !data) return <RhosoUnavailable state={rhoso} />;
  return <RhosoSection data={data} scanning={scanning} error={error} rescan={rescan} />;
};

export default RhosoTab;
