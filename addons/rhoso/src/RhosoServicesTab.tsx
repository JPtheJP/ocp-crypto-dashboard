/**
 * Body of the "RHOSO service-level crypto" tab: how the OpenStack
 * services are configured to use cryptography, with the add-on's
 * detection levels on top. Shares the scan and the Rescan button with the
 * OpenStack (RHOSO) Cryptography tab.
 */

import React from 'react';
import { DetectionLevels } from './components/DetectionLevels';
import { RhosoServiceCrypto } from './components/RhosoServiceCrypto';
import { RhosoUnavailable } from './components/RhosoUnavailable';
import { useRhoso } from './rhosoStore';

const RhosoServicesTab: React.FC = () => {
  const rhoso = useRhoso();
  const { data, present, scanning, rescan } = rhoso;
  if (!present || !data) return <RhosoUnavailable state={rhoso} />;
  return (
    <>
      <DetectionLevels data={data} />
      <RhosoServiceCrypto data={data} scanning={scanning} rescan={rescan} />
    </>
  );
};

export default RhosoServicesTab;
